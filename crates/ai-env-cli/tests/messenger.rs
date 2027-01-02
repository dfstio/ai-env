//! The messenger's two sides, joined: the client of this Mac (`bridge::messenger::client`), its folder and the owner's
//! entries, against the relay as production runs it (`RelayApp::run`), over real TLS, with the relay's own test support:
//! its rig, its stand-ins for S3 and DynamoDB and its clock (crates/ai-env-relay/tests/common). What each side does alone
//! is in its own tests; here is what only the two together can show.
//!
//! The clock is tokio's paused one, which the rig lets go on while nothing else happens: minutes pass in moments.

#[path = "../../ai-env-relay/tests/common/mod.rs"]
mod common;

use std::cell::RefCell;
use std::future::Future as _;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use ai_env_cli::bridge::messenger::client::{measure, Client, Failure, Listener, Relay, Source, TokenFile};
use ai_env_cli::bridge::messenger::control::Change;
use ai_env_cli::bridge::messenger::paths::Folder;
use ai_env_cli::store::Keystore;
use ai_env_cli::wire::time::{rfc3339_utc, unix_now};
use ai_env_messenger::limits::{PAUSE_S, TEXT_MAX, TOKEN_TTL_S, WAITING_MAX};
use ai_env_messenger::token::Claims;
use ai_env_messenger::wire::{Code, Event, FileInfo, FileToUpload, Kind, NewMessage, State};
use ai_env_relay::files::TLS_FILE;
use ai_env_worker::agent_lists::AgentKeyEntry;
use common::aws::{Service, Trouble, TABLE};
use common::post::{at_once, claims, client_tls, new, sha256, sign, World};
use common::rig::{agent_entry, AGENT_KEY_N, RELAY_ID};
use common::{certs, keys};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant, Sleep};

/// A line that gives a password a value, drawn here.
fn password_line() -> String {
    format!("DB_PASSWORD={}\n", hex::encode(uuid::Uuid::now_v7().as_bytes()))
}

/// The relay with all that is around it, and this Mac's folder.
struct Joint {
    world: World,
    folder: Folder,
    _keys: tempfile::TempDir,
}

impl Joint {
    /// Switched on, with an open port.
    async fn new() -> Joint {
        let mut joint = Joint::closed().await;
        joint.world.switch(true);
        joint.start().await;
        joint.world.open().await;
        joint
    }

    /// Without a switch and without a relay. The relay's clock begins at the time of this Mac's, which its client goes by.
    async fn closed() -> Joint {
        let (world, keys) = (World::closed_at(unix_now()).await, tempfile::tempdir().expect("a folder"));
        let folder = Folder::of(&Keystore::resolve(Some(keys.path().to_path_buf())).expect("a keystore"));
        std::fs::create_dir_all(folder.token("x").parent().expect("a folder")).expect("a folder");
        let joint = Joint { world, folder, _keys: keys };
        joint.relay_at(joint.world.addr);
        joint
    }

    /// The relay's process starts, with a key for the tokens that is good for a year from now.
    async fn start(&mut self) {
        self.world.start().await;
        let year = rfc3339_utc(self.world.now() + 365 * 86_400);
        self.world.rig().write_agent_key(&[AgentKeyEntry { not_after: year, ..agent_entry(&["*/*"], &[]) }]);
        self.world.rig().app.poll_files();
    }

    /// `relay.json` as `ai-env messenger tokens` writes it.
    fn relay_at(&self, addr: SocketAddr) {
        let authority = certs::ca_pem(&certs::Ca::new("test relay CA", keys::key_seed(11)));
        let relay = Relay { address: addr.ip(), port: addr.port(), relay_id: RELAY_ID.into(), authority };
        std::fs::write(self.folder.relay(), serde_json::to_string_pretty(&relay).expect("json") + "\n").expect("a file");
    }

    /// Signs a token and puts it into its file, as the owner's command does.
    fn token(&self, claims: &Claims) {
        std::fs::write(self.folder.token(&claims.sub), sign(&keys::test_mldsa_key(AGENT_KEY_N), claims) + "\n").expect("a file");
    }

    /// A program that speaks for `name`, with a connection of its own.
    fn program(&self, name: &str) -> Client {
        self.folder.client(name).expect("a client")
    }

    /// The program of an agent whose token was made now.
    fn agent(&self, name: &str, to: &[&str]) -> Client {
        self.token(&claims(name, to, self.world.now()));
        self.program(name)
    }

    /// A program whose requests go over `line`.
    fn agent_over(&self, line: &Line, name: &str, to: &[&str]) -> Client {
        self.relay_at(line.addr);
        let client = self.agent(name, to);
        self.relay_at(self.world.addr);
        client
    }

    /// The owner's command, as it goes into the table.
    fn owner(&self, change: &Change) -> Result<(), String> {
        let (operation, request) = change.request(TABLE, self.world.now());
        self.world.cloud.as_ops(operation, &request)
    }
}

/// The way between a program and the relay, which a test can spoil: it has the relay's key, so it reads both directions.
struct Line {
    addr: SocketAddr,
    spoil: Arc<Spoil>,
}

#[derive(Default)]
struct Spoil {
    /// So many of the next answers end their connection instead: the relay has done its work, and nobody hears of it.
    lose: Mutex<u32>,
    /// The connections of now stand, and nothing of the relay ever comes through them again.
    deaf: AtomicBool,
    /// The program speaks version 2.
    newer: AtomicBool,
}

impl Spoil {
    /// Whether the answer that is here now is lost.
    fn loses(&self) -> bool {
        let mut left = self.lose.lock().expect("no panic");
        let loses = *left > 0;
        *left -= u32::from(loses);
        loses
    }
}

impl Line {
    async fn to(world: &World) -> Line {
        let tls = ai_env_relay::tls::server_config(&world.rig().read(TLS_FILE)).expect("the relay's TLS").messenger;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("a port");
        let (addr, relay, spoil) = (listener.local_addr().expect("its address"), world.addr, Arc::<Spoil>::default());
        let line = Line { addr, spoil: Arc::clone(&spoil) };
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(Line::carry(tcp, tokio_rustls::TlsAcceptor::from(Arc::clone(&tls)), relay, Arc::clone(&spoil)));
            }
        });
        line
    }

    async fn carry(tcp: TcpStream, tls: tokio_rustls::TlsAcceptor, relay: SocketAddr, spoil: Arc<Spoil>) -> io::Result<()> {
        // The relay first: when it takes no connection, the program gets none.
        let to = TcpStream::connect(relay).await?;
        let to = client_tls().connect("ai-env-relay".try_into().expect("a name"), to).await?;
        let (mut from_relay, mut to_relay) = tokio::io::split(to);
        let (mut from_program, mut to_program) = tokio::io::split(tls.accept(tcp).await?);
        let there = async {
            let mut bytes = vec![0; 65_536];
            loop {
                let n = from_program.read(&mut bytes).await?;
                if n == 0 {
                    return Ok::<(), io::Error>(());
                }
                let version = b"ai-env-msg: 1\r\n";
                if let (true, Some(at)) = (spoil.newer.load(Ordering::SeqCst), bytes[..n].windows(version.len()).position(|w| w == version)) {
                    bytes[at + version.len() - 3] = b'2';
                }
                to_relay.write_all(&bytes[..n]).await?;
                to_relay.flush().await?;
            }
        };
        let back = async {
            let (mut bytes, mut deaf) = (vec![0; 65_536], false);
            loop {
                let n = from_relay.read(&mut bytes).await?;
                if n == 0 {
                    return to_program.shutdown().await;
                }
                if spoil.loses() {
                    return Ok(());
                }
                deaf |= spoil.deaf.load(Ordering::SeqCst);
                if !deaf {
                    to_program.write_all(&bytes[..n]).await?;
                    to_program.flush().await?;
                }
            }
        };
        tokio::select! { end = there => end, end = back => end }
    }

    /// The next answer is lost on its way.
    fn lose_one(&self) {
        self.lose(1);
    }

    fn lose(&self, answers: u32) {
        *self.spoil.lose.lock().expect("no panic") = answers;
    }

    /// Whether it was.
    fn lost(&self) -> bool {
        *self.spoil.lose.lock().expect("no panic") == 0
    }
}

/// An event in a word or two.
fn word(event: Result<Event, Failure>) -> String {
    match event {
        Ok(Event::Hello { .. }) => "hello".into(),
        Ok(Event::Message(m)) => format!("{} {}{}", m.number, m.text, if m.again { " again" } else { "" }),
        Ok(Event::Withdrawn { number }) => format!("withdrawn {number}"),
        Ok(Event::Paused { from, to, .. }) => format!("paused {from} {to}"),
        Ok(Event::Bye { code }) => format!("bye {code:?}"),
        Ok(other) => format!("{other:?}"),
        Err(failure) => format!("failed {:?}", failure.code),
    }
}

/// The next `n` events; what came until then, if they do not come within ten minutes.
async fn hear(listener: &mut Listener, n: usize) -> Vec<String> {
    let mut heard = Vec::new();
    while heard.len() < n {
        match timeout(Duration::from_secs(600), listener.next()).await {
            Ok(event) => heard.push(word(event)),
            Err(_) => break,
        }
    }
    heard
}

/// Nothing for a minute.
async fn quiet(joint: &Joint, listener: &mut Listener) {
    joint.world.pass(61).await;
    let heard = timeout(Duration::ZERO, listener.next()).await;
    assert!(heard.is_err(), "{heard:?}");
}

/// Uploads a file as an agent's program does, which looks for secrets first; its id.
async fn upload(client: &Client, name: &str, bytes: &[u8]) -> Result<String, Failure> {
    let file = measure(name, &mut io::Cursor::new(bytes.to_vec())).await?;
    bring(client, &file, bytes).await
}

/// Uploads `bytes` as the file that was measured before.
async fn bring(client: &Client, file: &FileToUpload, bytes: &[u8]) -> Result<String, Failure> {
    client.upload(file, async || Ok(Box::new(io::Cursor::new(bytes.to_vec())) as Source)).await
}

fn says(name: &str, bytes: &[u8]) -> FileToUpload {
    FileToUpload { name: name.into(), size: bytes.len() as u64, sha256: sha256(bytes) }
}

/// File `k` of message `n`.
async fn fetch(client: &Client, n: u64, k: u32) -> Result<(FileInfo, Vec<u8>), Failure> {
    client.download(n, k, async |_| Ok(Vec::new())).await
}

fn code<T: std::fmt::Debug>(result: Result<T, Failure>) -> Option<Code> {
    result.expect_err("a failure").code
}

// ---- what each request does ---------------------------------------------------------------------

/// Every request of the client, on one message with two files and its answer.
#[tokio::test(start_paused = true)]
async fn every_request_does_its_work() {
    let joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2", "vm-3"]), joint.agent("vm-2", &["vm-1"]));
    // The clock comes with the refusal of a request without a token.
    assert!(a.clock().await.expect("a time").abs_diff(unix_now()) <= 5);
    let shown = a.present(None).await.expect("a good token");
    assert_eq!((shown.name.as_str(), shown.waiting), ("vm-1", 0));

    let (notes, picture) = (b"# Notes\n\nAll good.\n".to_vec(), [vec![0u8, 1, 2, 0xff], vec![7; 200_000]].concat());
    let files = vec![upload(&a, "notes.md", &notes).await.expect("uploaded"), upload(&a, "Übersicht (März) \"2\".png", &picture).await.expect("uploaded")];
    let message = NewMessage { kind: Kind::Markdown, files, ..new(&["vm-2", "vm-3"], "**Done**: see the \"notes\" \u{1f600}") };
    let stored = a.send(&message).await.expect("stored");
    assert_eq!(stored.number, 1);

    let waiting = b.waiting().await.expect("a list");
    assert_eq!(waiting.iter().map(|m| (m.number, m.from.as_str(), m.files, m.state)).collect::<Vec<_>>(), [(1, "vm-1", 2, State::Stored)]);
    let got = b.get(1).await.expect("the message");
    assert_eq!((got.kind, &got.text, got.files.len(), got.stored_at), (Kind::Markdown, &message.text, 2, stored.stored_at));
    assert_eq!(b.report(1, State::Handed).await.expect("reported"), State::Handed);
    for (k, name, bytes) in [(1, "notes.md", &notes), (2, "Übersicht (März) \"2\".png", &picture)] {
        let (file, got) = fetch(&b, 1, k).await.expect("the file");
        assert_eq!((file.name.as_str(), file.sha256, &got), (name, sha256(bytes), bytes));
    }
    let states = a.status(1).await.expect("a status").receivers.into_iter().map(|r| (r.name, r.state)).collect::<Vec<_>>();
    assert_eq!(states, [("vm-2".into(), State::Handed), ("vm-3".into(), State::Stored)]);
    assert_eq!(b.report(1, State::WaitingOwner).await.expect("reported"), State::WaitingOwner);
    assert_eq!(b.report(1, State::Confirmed).await.expect("reported"), State::Confirmed);
    assert_eq!(code(b.report(1, State::Failed).await), Some(Code::BadState));
    assert!(b.waiting().await.expect("a list").is_empty());

    // The answer goes to the message by the number that its receiver knows.
    assert_eq!(b.send(&NewMessage { reply_to: Some(1), ..new(&["vm-1"], "Thanks.") }).await.expect("stored").number, 2);
    assert_eq!(a.get(2).await.expect("the answer").reply_to, Some(1));
    assert_eq!(code(a.get(3).await), Some(Code::NoSuchMessage));
    assert_eq!(code(a.send(&new(&["vm-9"], "x")).await), Some(Code::NotAllowed));
    assert!(joint.world.cloud.refused().is_empty(), "AWS refused nothing: {:?}", joint.world.cloud.refused());
}

/// The longest text, and one of the characters that take the most room in JSON.
#[tokio::test(start_paused = true)]
async fn the_longest_texts_go_through() {
    let joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));
    let mut ears = b.listen();
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    for (n, text) in [(1, "x".repeat(TEXT_MAX)), (2, "\"\n".repeat(TEXT_MAX / 2))] {
        assert_eq!(a.send(&new(&["vm-2"], &text)).await.expect("stored").number, n);
        assert_eq!(hear(&mut ears, 1).await, [format!("{n} {text}")]);
        assert_eq!(b.get(n).await.expect("the message").text, text);
    }
    assert_eq!(code(a.send(&new(&["vm-2"], &"x".repeat(TEXT_MAX + 1))).await), Some(Code::TooLarge));
}

/// A program that begins anew hears of nothing before that. Its answer is lost, and a message comes before the program asks
/// again: that one is its own.
#[tokio::test(start_paused = true)]
async fn a_fresh_start_that_is_repeated_drops_nothing_more() {
    let joint = Joint::new().await;
    let line = Line::to(&joint.world).await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent_over(&line, "vm-2", &["vm-1"]));
    a.send(&new(&["vm-2"], "to the one before")).await.expect("stored");
    assert_eq!(b.present(None).await.expect("a good token").waiting, 1);

    line.lose_one();
    let (again, start) = (b.clone(), uuid::Uuid::now_v7().to_string());
    let starting = tokio::spawn(async move { again.present(Some(&start)).await });
    joint.world.until("the answer is lost", |_| line.lost()).await;
    joint.world.freeze(true);
    a.send(&new(&["vm-2"], "to the new one")).await.expect("stored");
    joint.world.freeze(false);
    assert_eq!(starting.await.expect("no panic").expect("the first answer").waiting, 1);
    let mut ears = b.listen();
    assert_eq!(hear(&mut ears, 2).await, ["hello", "2 to the new one"]);
    quiet(&joint, &mut ears).await;
}

/// The relay did the work and its answer never came: the client's own repeat finds what is there.
#[tokio::test(start_paused = true)]
async fn a_lost_answer_to_any_request_is_asked_for_again_and_nothing_happens_twice() {
    let joint = Joint::new().await;
    let line = Line::to(&joint.world).await;
    let (a, b) = (joint.agent_over(&line, "vm-1", &["vm-2"]), joint.agent_over(&line, "vm-2", &["vm-1"]));
    let mut ears = joint.program("vm-2").listen();
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);

    line.lose_one();
    assert_eq!(a.present(None).await.expect("a good token").name, "vm-1");
    assert!(line.lost());
    // Both answers to an upload: that there is a place, and that the bytes are there.
    line.lose_one();
    let opened = RefCell::new(Vec::new());
    let open = async || {
        opened.borrow_mut().push(line.lost());
        if opened.borrow().len() == 1 {
            line.lose_one();
        }
        Ok(Box::new(io::Cursor::new(b"some text".to_vec())) as Source)
    };
    let files = vec![a.upload(&says("a.txt", b"some text"), open).await.expect("uploaded")];
    assert_eq!(opened.into_inner(), [true, true], "the bytes went twice");
    line.lose_one();
    let message = NewMessage { files, ..new(&["vm-2"], "once") };
    assert_eq!(a.send(&message).await.expect("stored").number, 1);
    assert!(line.lost());
    assert_eq!(a.send(&message).await.expect("the same answer").number, 1);
    assert_eq!(hear(&mut ears, 1).await, ["1 once"]);

    line.lose_one();
    assert_eq!(b.waiting().await.expect("a list").len(), 1);
    assert!(line.lost());
    line.lose_one();
    assert_eq!(b.get(1).await.expect("the message").text, "once");
    assert!(line.lost());
    line.lose_one();
    assert_eq!(a.status(1).await.expect("a status").receivers[0].state, State::Stored);
    assert!(line.lost());
    for state in [State::Handed, State::WaitingOwner, State::Confirmed] {
        line.lose_one();
        assert_eq!(b.report(1, state).await.expect("reported"), state);
        assert!(line.lost());
    }
    line.lose_one();
    let (_, got) = fetch(&b, 1, 1).await.expect("the file");
    assert!(line.lost() && got == b"some text");

    quiet(&joint, &mut ears).await;
    assert_eq!(joint.world.received("vm-2"), [(1, "confirmed".to_string())]);
    let bodies = joint.world.cloud.objects("record/").into_iter().filter(|key| key.ends_with("/message.json")).count();
    assert_eq!(bodies, 1, "one message in the record");
}

/// Every try of the relay's answer is lost: the client says that it does not know, and the same message later finds the first.
#[tokio::test(start_paused = true)]
async fn when_no_answer_comes_at_all_the_client_says_that_it_does_not_know() {
    let joint = Joint::new().await;
    let line = Line::to(&joint.world).await;
    let a = joint.agent_over(&line, "vm-1", &["vm-2"]);
    let message = new(&["vm-2"], "once");
    line.lose(100);
    let failure = a.send(&message).await.expect_err("no answer");
    assert!(failure.unsure && failure.code.is_none() && failure.text.contains("not known whether the message was stored"), "{failure:?}");
    line.lose(0);
    assert_eq!(a.send(&message).await.expect("the first answer").number, 1);
    assert_eq!(joint.world.received("vm-2").len(), 1);
}

// ---- files --------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_file_that_is_not_what_it_should_be_goes_nowhere() {
    let joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));

    // It changed after it was measured: nothing whole goes to S3, and no message can name it.
    assert_eq!(code(bring(&a, &says("a.txt", b"some text"), b"some tex!").await), None);
    assert!(joint.world.cloud.objects("upload/").is_empty());

    // A secret: this Mac finds it. And a program that does not look for it meets the relay, which does.
    let in_latin = [b"caf\xe9 \xfc\n".to_vec(), password_line().into_bytes()].concat();
    let token = sign(&keys::test_mldsa_key(AGENT_KEY_N), &claims("vm-3", &["vm-1"], 1));
    let secrets = [password_line().into_bytes(), in_latin, format!("use {token}\n").into_bytes()];
    for bytes in &secrets {
        assert_eq!(code(upload(&a, "a.txt", bytes).await), Some(Code::SecretFound));
        let failure = bring(&a, &says("a.txt", bytes), bytes).await.expect_err("a secret");
        assert!(failure.code == Some(Code::SecretFound) && failure.text.starts_with("the file \"a.txt\" was not uploaded: The file holds ") && !failure.unsure, "{failure:?}");
        assert!(joint.world.cloud.objects("upload/").is_empty(), "S3 never had all of it");
    }
    assert_eq!(code(a.send(&new(&["vm-2"], &password_line())).await), Some(Code::SecretFound));

    // An old 8-bit text without one goes through as it is.
    let latin = b"gr\xfc\xdfe aus K\xf6ln\n";
    let files = vec![upload(&a, "latin.txt", latin).await.expect("uploaded")];
    let first = NewMessage { files: files.clone(), ..new(&["vm-2"], "see the file") };
    assert_eq!(a.send(&first).await.expect("stored").number, 1);
    assert_eq!(fetch(&b, 1, 1).await.expect("the file").1, latin);

    // An upload goes with one message, however often that one is repeated.
    assert_eq!(code(a.send(&NewMessage { files, ..new(&["vm-2"], "the same file") }).await), Some(Code::FileMissing));
    assert_eq!(a.send(&first).await.expect("the same answer").number, 1);
    assert_eq!(joint.world.received("vm-2").len(), 1, "nothing else was sent");
}

/// What the bucket gives is not what the message names: the program says so and does not take it for the file.
#[tokio::test(start_paused = true)]
async fn a_file_that_was_damaged_on_its_way_is_refused() {
    let joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));
    let files = vec![upload(&a, "a.txt", b"some text").await.expect("uploaded")];
    a.send(&NewMessage { files, ..new(&["vm-2"], "x") }).await.expect("stored");
    let key = joint.world.cloud.objects("record/").into_iter().find(|key| key.ends_with("/file-1")).expect("the file");
    joint.world.cloud.damage(&key);
    let failure = fetch(&b, 1, 1).await.expect_err("damaged");
    assert!(failure.code.is_none() && failure.text.contains("is not what was sent"), "{failure:?}");
}

/// S3 breaks off in the middle, both ways, as often as the client tries but once: the file goes through.
#[tokio::test(start_paused = true)]
async fn a_file_that_breaks_off_goes_through_in_a_later_try() {
    let joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));
    let bytes = (0..700_000u32).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    let gets = || joint.world.cloud.calls().iter().filter(|call| call.starts_with("S3 GET record/")).count();
    for trouble in [Trouble::HangUp, Trouble::Status(500, "InternalError")] {
        joint.world.cloud.trouble(Service::S3, "PUT upload/", trouble, 3);
        let files = vec![upload(&a, "a.bin", &bytes).await.expect("uploaded")];
        a.send(&NewMessage { files, ..new(&["vm-2"], "x") }).await.expect("stored");
    }
    joint.world.cloud.trouble(Service::S3, "GET record/", Trouble::Cut, 3);
    let made = RefCell::new(0);
    let (_, got) = b.download(1, 1, async |_| { *made.borrow_mut() += 1; Ok(Vec::new()) }).await.expect("the file");
    assert!(got == bytes);
    assert_eq!((made.into_inner(), gets()), (4, 4), "each try begins anew");
}

// ---- who listens --------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_message_reaches_its_receiver_over_a_restart_and_a_crash_of_the_relay() {
    let mut joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));
    // Nobody listens yet.
    for text in ["one", "two"] {
        a.send(&new(&["vm-2"], text)).await.expect("stored");
    }
    let mut ears = b.listen();
    assert_eq!(hear(&mut ears, 3).await, ["hello", "1 one", "2 two"]);
    a.send(&new(&["vm-2"], "three")).await.expect("stored");
    assert_eq!(hear(&mut ears, 1).await, ["3 three"]);
    b.report(1, State::Confirmed).await.expect("reported");
    b.report(2, State::Handed).await.expect("reported");

    // A restart, with a message on its way meanwhile: who sends it waits for the relay.
    joint.world.stop().await;
    let sending = tokio::spawn({
        let a = a.clone();
        async move { a.send(&new(&["vm-2"], "four")).await }
    });
    joint.start().await;
    assert_eq!(sending.await.expect("no panic").expect("stored").number, 4);
    assert_eq!(hear(&mut ears, 3).await, ["bye Off", "hello", "4 four"]);
    quiet(&joint, &mut ears).await;

    // A crash says nothing at all.
    joint.world.crash().await;
    joint.start().await;
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    a.send(&new(&["vm-2"], "five")).await.expect("stored");
    assert_eq!(hear(&mut ears, 1).await, ["5 five"]);
    quiet(&joint, &mut ears).await;

    // Another program of the name: what the first one reported comes again and says so, then what nobody reported.
    drop(ears);
    let mut ears = joint.program("vm-2").listen();
    assert_eq!(hear(&mut ears, 5).await, ["hello", "2 two again", "3 three", "4 four", "5 five"]);
    quiet(&joint, &mut ears).await;
}

/// The network is gone and nobody says so. The listener notices, takes its place back, and is not mistaken for another
/// program by itself.
#[tokio::test(start_paused = true)]
async fn a_dead_connection_is_noticed_and_its_place_taken_back() {
    let joint = Joint::new().await;
    let line = Line::to(&joint.world).await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent_over(&line, "vm-2", &["vm-1"]));
    let mut ears = b.listen();
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    quiet(&joint, &mut ears).await;
    line.spoil.deaf.store(true, Ordering::SeqCst);
    a.send(&new(&["vm-2"], "into the void")).await.expect("stored");
    joint.world.pass(30).await;
    line.spoil.deaf.store(false, Ordering::SeqCst);
    assert_eq!(hear(&mut ears, 2).await, ["hello", "1 into the void"]);
    // A message that was on its way when its connection ended comes over the next one.
    line.lose_one();
    a.send(&new(&["vm-2"], "cut short")).await.expect("stored");
    assert_eq!(hear(&mut ears, 2).await, ["hello", "2 cut short"]);
    assert!(line.lost());
    quiet(&joint, &mut ears).await;
}

/// Two programs with one name: the second one gets it, the first one stays away, also over a restart, until it is asked for.
#[tokio::test(start_paused = true)]
async fn the_later_program_has_the_name() {
    let mut joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));
    let mut first = b.listen();
    assert_eq!(hear(&mut first, 1).await, ["hello"]);
    let mut second = joint.program("vm-2").listen();
    assert_eq!(hear(&mut second, 1).await, ["hello"]);
    assert_eq!(hear(&mut first, 2).await, ["failed Some(Elsewhere)", "failed Some(Elsewhere)"]);
    joint.world.stop().await;
    joint.start().await;
    assert_eq!(hear(&mut second, 2).await, ["bye Off", "hello"]);
    a.send(&new(&["vm-2"], "one")).await.expect("stored");
    assert_eq!(hear(&mut second, 1).await, ["1 one"]);
    quiet(&joint, &mut second).await;
    // Its other requests go on; only listening is one program's.
    assert_eq!(b.waiting().await.expect("a list").len(), 1);
    let mut first = b.listen();
    assert_eq!(hear(&mut first, 2).await, ["hello", "1 one"]);
    assert_eq!(hear(&mut second, 1).await, ["failed Some(Elsewhere)"]);
}

// ---- the owner ----------------------------------------------------------------------------------

/// Each entry that `ai-env messenger on|off|revoke|release` writes, as it writes it, while programs listen.
#[tokio::test(start_paused = true)]
async fn the_relay_does_what_the_owners_entries_say() {
    let mut joint = Joint::closed().await;
    joint.start().await;
    joint.world.shut("switched off").await;
    joint.owner(&Change::Switch(true)).expect("written");
    joint.world.open().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));
    let (mut of_a, mut of_b) = (a.listen(), b.listen());
    assert_eq!((hear(&mut of_a, 1).await, hear(&mut of_b, 1).await), (vec!["hello".to_string()], vec!["hello".to_string()]));

    // Off, and on again: everybody comes back without help.
    joint.owner(&Change::Switch(false)).expect("written");
    joint.world.shut("switched off").await;
    assert_eq!((hear(&mut of_a, 1).await, hear(&mut of_b, 1).await), (vec!["bye Off".to_string()], vec!["bye Off".to_string()]));
    assert!(!a.send(&new(&["vm-2"], "while it is off")).await.expect_err("off").unsure);
    joint.owner(&Change::Switch(true)).expect("written");
    joint.world.open().await;
    assert_eq!((hear(&mut of_a, 1).await, hear(&mut of_b, 1).await), (vec!["hello".to_string()], vec!["hello".to_string()]));

    // Revoked: the listener ends, what it sent and nobody took is taken back, its requests are refused.
    a.send(&new(&["vm-2"], "one")).await.expect("stored");
    assert_eq!(hear(&mut of_b, 1).await, ["1 one"]);
    assert_eq!(joint.owner(&Change::Release("vm-1".into())), Err("ConditionalCheckFailedException".to_string()), "it is not revoked");
    joint.owner(&Change::Revoke("vm-1".into())).expect("written");
    assert_eq!(hear(&mut of_a, 1).await, ["failed Some(TokenRevoked)"]);
    assert_eq!(hear(&mut of_b, 1).await, ["withdrawn 1"]);
    assert_eq!(code(a.send(&new(&["vm-2"], "two")).await), Some(Code::TokenRevoked));
    assert_eq!(code(b.get(1).await), Some(Code::NoSuchMessage));

    // Released: its message comes again. The token of before stays refused, and a new one is all that its programs need.
    joint.world.pass(5).await;
    joint.owner(&Change::Release("vm-1".into())).expect("written");
    joint.owner(&Change::Release("vm-1".into())).expect("the same again");
    assert_eq!(hear(&mut of_b, 1).await, ["1 one"]);
    assert_eq!(code(a.present(None).await), Some(Code::TokenRevoked));
    quiet(&joint, &mut of_a).await;
    joint.token(&claims("vm-1", &["vm-2"], joint.world.now()));
    assert_eq!(hear(&mut of_a, 1).await, ["hello"]);
    b.send(&NewMessage { reply_to: Some(1), ..new(&["vm-1"], "two") }).await.expect("stored");
    assert_eq!(hear(&mut of_a, 1).await, ["2 two"]);
    assert!(joint.world.cloud.refused().is_empty(), "{:?}", joint.world.cloud.refused());
}

/// After two crashes the messenger waits for its owner's `on`, and then all is as before.
#[tokio::test(start_paused = true)]
async fn after_two_crashes_the_owners_on_brings_everybody_back() {
    let mut joint = Joint::new().await;
    let b = joint.agent("vm-2", &["vm-1"]);
    let mut ears = b.listen();
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    joint.world.crash().await;
    joint.start().await;
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    joint.world.crash().await;
    joint.start().await;
    joint.world.shut("held back").await;
    joint.world.pass(120).await;
    assert!(ears.trouble().is_some());
    joint.owner(&Change::Switch(true)).expect("written");
    let began = Instant::now();
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    assert!(began.elapsed() <= Duration::from_secs(60), "{:?}", began.elapsed());
}

/// A token ends in its time, or a newer one was shown: the listener says why, and goes on with the new one from its file.
#[tokio::test(start_paused = true)]
async fn a_renewed_token_needs_no_restart_of_a_program() {
    let joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));
    let mut ears = b.listen();
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    // The owner's command writes the file, then shows the token: the listener has it at once.
    joint.world.pass(10).await;
    joint.token(&claims("vm-2", &["vm-1"], joint.world.now()));
    joint.program("vm-2").present(None).await.expect("a good token");
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    a.send(&new(&["vm-2"], "one")).await.expect("stored");
    assert_eq!(hear(&mut ears, 1).await, ["1 one"]);

    // One that has two minutes left.
    joint.token(&claims("vm-3", &["vm-1"], joint.world.now() - TOKEN_TTL_S + 120));
    let c = joint.program("vm-3");
    let mut ears = c.listen();
    assert_eq!(hear(&mut ears, 2).await, ["hello", "failed Some(TokenEnded)"]);
    assert_eq!(code(c.waiting().await), Some(Code::TokenEnded));
    quiet(&joint, &mut ears).await;
    joint.token(&claims("vm-3", &["vm-1"], joint.world.now()));
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
}

// ---- the relay's limits -------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_pause_says_until_when_and_the_owner_can_end_it() {
    let joint = Joint::new().await;
    joint.token(&Claims { per_hour: 2, ..claims("vm-1", &["vm-2"], joint.world.now()) });
    let (a, b) = (joint.program("vm-1"), joint.agent("vm-2", &["vm-1"]));
    let (mut of_a, mut of_b) = (a.listen(), b.listen());
    assert_eq!((hear(&mut of_a, 1).await, hear(&mut of_b, 1).await), (vec!["hello".to_string()], vec!["hello".to_string()]));
    for text in ["one", "two"] {
        a.send(&new(&["vm-2"], text)).await.expect("stored");
    }
    assert_eq!(hear(&mut of_b, 2).await, ["1 one", "2 two"]);
    let third = new(&["vm-2"], "three");
    let failure = a.send(&third).await.expect_err("it rests");
    assert_eq!((failure.code, failure.name.as_deref(), failure.unsure), (Some(Code::Paused), Some("vm-2"), false));
    assert!(failure.until.is_some_and(|until| until.abs_diff(joint.world.now() + PAUSE_S) <= 30), "{failure:?}");
    assert_eq!((hear(&mut of_a, 1).await, hear(&mut of_b, 1).await), (vec!["paused vm-1 vm-2".to_string()], vec!["paused vm-1 vm-2".to_string()]));
    joint.world.pass(5).await;
    joint.owner(&Change::Unpause("vm-1".into(), "vm-2".into())).expect("written");
    joint.world.pass(15).await;
    assert_eq!(a.send(&third).await.expect("stored").number, 3);
    assert_eq!(hear(&mut of_b, 1).await, ["3 three"]);
}

/// Fifty messages one after the other, faster than the relay takes requests of one name: the client waits for its turn.
#[tokio::test(start_paused = true)]
async fn a_full_inbox_names_its_owner_and_a_fast_sender_is_only_slowed_down() {
    let joint = Joint::new().await;
    joint.token(&Claims { per_hour: 3_600, ..claims("vm-1", &["vm-2", "vm-3"], joint.world.now()) });
    let (a, b) = (joint.program("vm-1"), joint.agent("vm-2", &["vm-1"]));
    for n in 1..=u64::from(WAITING_MAX) {
        assert_eq!(a.send(&new(&["vm-2"], "x")).await.expect("stored").number, n);
    }
    let failure = a.send(&new(&["vm-3", "vm-2"], "x")).await.expect_err("it is full");
    assert_eq!((failure.code, failure.name.as_deref(), failure.unsure), (Some(Code::InboxFull), Some("vm-2"), false));
    assert!(joint.world.received("vm-3").is_empty(), "all or none");
    b.report(1, State::Confirmed).await.expect("reported");
    a.send(&new(&["vm-3", "vm-2"], "x")).await.expect("stored");

    // The limit is each sender's own. All that wait make a list of several pages, and a listener gets them in their order.
    joint.token(&Claims { per_hour: 3_600, ..claims("vm-3", &["vm-2"], joint.world.now()) });
    let c = joint.program("vm-3");
    for _ in 0..WAITING_MAX {
        c.send(&new(&["vm-2"], "x")).await.expect("stored");
    }
    let numbers = 2..=2 * u64::from(WAITING_MAX) + 1;
    assert_eq!(b.waiting().await.expect("a list").iter().map(|m| m.number).collect::<Vec<_>>(), numbers.clone().collect::<Vec<_>>());
    let mut ears = b.listen();
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
    for n in numbers {
        assert_eq!(hear(&mut ears, 1).await, [format!("{n} x")]);
    }
}

/// A program that listens and asks for many things at once, then a second one of the same name beside it: the relay gives a
/// name four connections, and nobody notices.
#[tokio::test(start_paused = true)]
async fn many_requests_at_once_of_one_name_all_get_their_answers() {
    let joint = Joint::new().await;
    let (a, b) = (joint.agent("vm-1", &["vm-2"]), joint.agent("vm-2", &["vm-1"]));
    let (mut of_a, mut of_b) = (a.listen(), b.listen());
    assert_eq!((hear(&mut of_a, 1).await, hear(&mut of_b, 1).await), (vec!["hello".to_string()], vec!["hello".to_string()]));
    let send = |from: &Client, n: usize| {
        let from = from.clone();
        async move { from.send(&new(&["vm-2"], &format!("m{n}"))).await.map(|stored| stored.number) }
    };
    let began = Instant::now();
    let sent = at_once((0..30).map(|n| send(&a, n))).await;
    assert!(sent.iter().all(Result::is_ok) && began.elapsed() < Duration::from_secs(30), "one program, {:?}: {sent:?}", began.elapsed());
    let (other, began) = (joint.program("vm-1"), Instant::now());
    let sent = at_once((0..12).map(|n| send(if n % 2 == 0 { &a } else { &other }, n))).await;
    assert!(sent.iter().all(Result::is_ok) && began.elapsed() < Duration::from_secs(30), "two programs, {:?}: {sent:?}", began.elapsed());
    assert_eq!(hear(&mut of_b, 42).await.len(), 42);
    quiet(&joint, &mut of_a).await;
}

/// The relay refuses before it read the body, and closes: the program hears the refusal, not a lost connection, and its next
/// request goes through at once.
#[tokio::test(start_paused = true)]
async fn a_refusal_that_closes_the_connection_is_heard() {
    let joint = Joint::new().await;
    let a = joint.agent("vm-1", &["vm-2"]);
    a.present(None).await.expect("a good token");
    let old = std::fs::read(joint.folder.token("vm-1")).expect("the token");
    joint.world.pass(2).await;
    joint.agent("vm-1", &["vm-2"]).present(None).await.expect("a good token");
    let new_token = std::fs::read(joint.folder.token("vm-1")).expect("the token");
    let large = "\"".repeat(TEXT_MAX);
    for _ in 0..5 {
        std::fs::write(joint.folder.token("vm-1"), &old).expect("a file");
        let failure = a.send(&new(&["vm-2"], &large)).await.expect_err("an old token");
        assert_eq!((failure.code, failure.unsure), (Some(Code::TokenReplaced), false), "{failure:?}");
        std::fs::write(joint.folder.token("vm-1"), &new_token).expect("a file");
        a.send(&new(&["vm-2"], &large)).await.expect("stored");
    }
}

/// The owner's command shows the new tokens of all agents over one connection: 40 of them would not get one each.
#[tokio::test(start_paused = true)]
async fn the_tokens_of_many_agents_are_shown_over_one_connection() {
    let joint = Joint::new().await;
    let (first, began) = (joint.agent("vm-1", &["vm-2"]), Instant::now());
    for n in 1..=40 {
        let name = format!("vm-{n}");
        joint.token(&claims(&name, &["lead"], joint.world.now()));
        assert_eq!(first.holder(Arc::new(TokenFile(joint.folder.token(&name)))).present(None).await.expect("a good token").name, name);
    }
    assert!(began.elapsed() < Duration::from_secs(15), "{:?}", began.elapsed());
}

/// `n` agents behind this one address that listen, each with leave to write to the next one.
fn agents(joint: &Joint, n: usize) -> Vec<(Client, Listener)> {
    let agent = |i| joint.agent(&format!("vm-{i}"), &[&format!("vm-{}", (i + 1) % n)]);
    (0..n).map(agent).map(|client| (client.clone(), client.listen())).collect()
}

/// Twenty agents behind one address lose the relay at the same moment. All listen again within seconds, and when each of
/// them writes at once, all are through within a minute and a half: the relay takes one new connection a second.
#[tokio::test(start_paused = true)]
async fn twenty_agents_behind_one_address_come_back_after_a_restart_and_a_crash() {
    let mut joint = Joint::new().await;
    let mut all = agents(&joint, 20);
    for (_, ears) in &mut all {
        assert_eq!(hear(ears, 1).await, ["hello"]);
    }
    for crash in [false, true] {
        if crash {
            joint.world.crash().await;
        } else {
            joint.world.stop().await;
        }
        joint.start().await;
        let began = Instant::now();
        for (_, ears) in &mut all {
            let events: &[&str] = if crash { &["hello"] } else { &["bye Off", "hello"] };
            assert_eq!(hear(ears, events.len()).await, events);
        }
        let back = began.elapsed();
        let sent = at_once(all.iter().enumerate().map(|(i, (client, _))| {
            let (client, to) = (client.clone(), format!("vm-{}", (i + 1) % 20));
            async move { client.send(&new(&[to.as_str()], "are you there?")).await }
        }))
        .await;
        assert!(sent.iter().all(Result::is_ok), "{sent:?}");
        println!("crash: {crash}; all listen after {back:?}, and all have written after {:?}", began.elapsed() - back);
        assert!(back < Duration::from_secs(20) && began.elapsed() < Duration::from_secs(100), "{back:?}, {:?}", began.elapsed());
        for (_, ears) in &mut all {
            assert_eq!(hear(ears, 1).await.len(), 1);
        }
    }
}

/// More agents behind the bastion than the relay lets listen there: 40 do, the others learn why they do not, and each of
/// them can write. Who goes makes room.
#[tokio::test(start_paused = true)]
async fn of_more_agents_than_the_bastion_has_places_all_can_write() {
    let joint = Joint::new().await;
    let all = agents(&joint, 48);
    joint.world.pass(120).await;
    let listen = |all: &[(Client, Listener)]| all.iter().filter(|(_, ears)| ears.trouble().is_none()).count();
    assert_eq!((listen(&all), joint.world.status().messenger_listeners), (40, 40));
    let why = all.iter().find_map(|(_, ears)| ears.trouble()).expect("a reason");
    assert!(why.code == Some(Code::Busy) && why.text.contains("too many agents listen"), "{why:?}");
    for (i, (client, _)) in all.iter().enumerate() {
        client.send(&new(&[&format!("vm-{}", (i + 1) % 48)], "x")).await.expect("stored");
    }
    let mut waited: Vec<_> = (0..).zip(all).filter(|(_, (_, ears))| ears.trouble().is_some()).collect();
    joint.world.pass(120).await;
    assert_eq!(waited.iter().filter(|(_, (_, ears))| ears.trouble().is_none()).count(), 8);
    for (i, (_, ears)) in &mut waited {
        // vm-0 wrote before somebody wrote to it, and what a name sends takes a number of that name too.
        let number = if *i == 0 { 2 } else { 1 };
        assert_eq!(hear(ears, 2).await, ["hello".to_string(), format!("{number} x")], "vm-{i}");
    }
}

// ---- two sides that are not alike ---------------------------------------------------------------

/// The relay's clock is ahead of this Mac's, then behind it: a rest that it names is a time of its own clock.
#[tokio::test(start_paused = true)]
async fn two_clocks_that_differ_keep_nobody_waiting() {
    let joint = Joint::new().await;
    joint.world.leap((unix_now() + 45).saturating_sub(joint.world.now()));
    // A token that this Mac signs, whose clock is 45 s behind the relay's, then one 50 s ahead.
    joint.token(&claims("vm-1", &["vm-2"], joint.world.now() - 45));
    let a = joint.program("vm-1");
    a.present(None).await.expect("a good token");
    let began = Instant::now();
    for _ in 0..30 {
        a.waiting().await.expect("a list");
    }
    assert!(began.elapsed() < Duration::from_secs(30), "{:?}", began.elapsed());
    joint.token(&claims("vm-1", &["vm-2"], joint.world.now() + 50));
    a.present(None).await.expect("a good token");
    joint.token(&claims("vm-1", &["vm-2"], joint.world.now() + 200));
    assert_eq!(code(a.present(None).await), Some(Code::TokenRefused));
}

#[tokio::test(start_paused = true)]
async fn a_relay_of_another_version_says_what_to_do() {
    let joint = Joint::new().await;
    let line = Line::to(&joint.world).await;
    let a = joint.agent_over(&line, "vm-1", &["vm-2"]);
    line.spoil.newer.store(true, Ordering::SeqCst);
    let failure = a.send(&new(&["vm-2"], "x")).await.expect_err("another version");
    assert!(failure.code == Some(Code::BadRequest) && failure.text.contains("update ai-env") && !failure.unsure, "{failure:?}");
    let mut ears = a.listen();
    assert_eq!(hear(&mut ears, 1).await, ["failed Some(BadRequest)"]);
    quiet(&joint, &mut ears).await;
    line.spoil.newer.store(false, Ordering::SeqCst);
    assert_eq!(hear(&mut ears, 1).await, ["hello"]);
}

/// A body that comes slowly: up to 50,000 bytes after each pause.
struct Slow {
    left: Vec<u8>,
    each: Duration,
    wait: Pin<Box<Sleep>>,
}

impl AsyncRead for Slow {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.left.is_empty() {
            return Poll::Ready(Ok(()));
        }
        ready!(self.wait.as_mut().poll(cx));
        let next = Instant::now() + self.each;
        self.wait.as_mut().reset(next);
        let n = buf.remaining().min(50_000).min(self.left.len());
        buf.put_slice(&self.left[..n]);
        self.left.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl Slow {
    fn source(bytes: &[u8], each: Duration) -> Source {
        Box::new(Slow { left: bytes.to_vec(), each, wait: Box::pin(tokio::time::sleep(each)) })
    }
}

/// A file that comes slowly arrives, as long as something moves every half minute. One that stands still is given up.
#[tokio::test(start_paused = true)]
async fn a_slow_file_arrives_and_one_that_stands_still_does_not() {
    let joint = Joint::new().await;
    let a = joint.agent("vm-1", &["vm-2"]);
    let bytes = [vec![0u8], vec![7; 249_999]].concat();
    for (each, arrives) in [(24, true), (45, false)] {
        let (began, opened) = (Instant::now(), RefCell::new(0));
        let open = async || {
            *opened.borrow_mut() += 1;
            Ok(Slow::source(&bytes, Duration::from_secs(each)))
        };
        let end = a.upload(&says("a.bin", &bytes), open).await;
        assert_eq!((end.is_ok(), opened.into_inner()), (arrives, if arrives { 1 } else { 4 }), "{each}: {end:?}");
        // Five times 24 s; or four tries, each of which the relay ends after 30 s.
        assert!(began.elapsed() >= Duration::from_secs(120), "{:?}", began.elapsed());
    }
}

/// Six agents with a file each, and the relay has four places: the others wait, and all files arrive. So do two files of
/// one agent, one after the other.
#[tokio::test(start_paused = true)]
async fn files_wait_for_a_place_and_all_arrive() {
    let joint = Joint::new().await;
    let bytes = [vec![0u8], vec![7; 199_999]].concat();
    let slow = |client: Client| {
        let bytes = &bytes;
        async move { client.upload(&says("a.bin", bytes), async || Ok(Slow::source(bytes, Duration::from_secs(20)))).await.map(|_| Instant::now()) }
    };
    let began = Instant::now();
    let agents: Vec<Client> = (1..=6).map(|n| joint.agent(&format!("vm-{n}"), &["lead"])).collect();
    let mut ends: Vec<Duration> = futures_util::future::join_all(agents.iter().cloned().map(slow)).await.into_iter().map(|end| end.expect("uploaded") - began).collect();
    ends.sort();
    // One takes 80 s: 200,000 bytes, 50,000 of them each 20 s.
    assert!(ends[3] < Duration::from_secs(120) && ends[4] >= Duration::from_secs(160), "{ends:?}");
    let began = Instant::now();
    let both = futures_util::future::join_all([slow(agents[0].clone()), slow(joint.program("vm-1"))]).await;
    assert!(both.into_iter().all(|end| end.is_ok()) && began.elapsed() >= Duration::from_secs(160), "{:?}", began.elapsed());
    assert_eq!(joint.world.cloud.objects("upload/").len(), 8);
}

/// The relay's answer to an upload of 100 MB is lost, and that costs this one's bytes once more. Its own tries do not.
#[tokio::test(start_paused = true)]
async fn a_lost_answer_costs_one_file_of_the_days_sum() {
    let joint = Joint::new().await;
    let line = Line::to(&joint.world).await;
    let a = joint.agent_over(&line, "vm-1", &["vm-2"]);
    line.lose_one();
    let file = FileToUpload { size: 100_000_000, ..says("1.bin", b"") };
    let failure = bring(&a, &file, b"").await.expect_err("nothing is in this file");
    assert!(failure.code.is_none() && failure.text.contains("1.bin"), "it has a place, and the file is empty: {failure:?}");
    assert_eq!(joint.world.cloud.items("DAY#vm-1")[0].1["bytes"].as_u64(), Some(200_000_000));
}
