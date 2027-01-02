//! The messenger end to end: the relay as production runs it, agents over real TLS, the stand-ins for S3 and DynamoDB
//! (`common/post.rs`). What each part does with its own faults is in the unit tests beside it; here the parts are one.

mod common;

use std::time::{Duration, Instant};

use ai_env_messenger::limits::{BODY_MAX, TEXT_MAX, TOKEN_TTL_S, WAIT_S};
use ai_env_messenger::wire::{Code, Event, Kind, NewMessage, State};
use ai_env_relay::files::TLS_FILE;
use ai_env_relay::messenger::settings::Wanted;
use ai_env_worker::agent_lists::RevokedEntry;
use common::aws::{Service, Trouble};
use common::keys::test_mldsa_key;
use common::logs::{hear_the_relay, Written};
use common::post::{claims, new, sha256, sign, Agent, World};
use common::rig::{answered, call, catalog_a, T0};
use common::worker::{Script, TestWorker};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A line that gives a password a value, drawn here.
fn password_line() -> String {
    format!("DB_PASSWORD={}\n", hex::encode(uuid::Uuid::now_v7().as_bytes()))
}

/// One request byte by byte, and all that comes back until the connection ends; without its `date`.
async fn raw(agent: &Agent, request: &str) -> String {
    let mut stream = agent.dial().await.expect("a connection");
    stream.write_all(request.as_bytes()).await.expect("sent");
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer).await;
    let answer = String::from_utf8(answer).expect("text");
    assert_eq!(answer.matches("\r\ndate: ").count(), 1, "{answer}");
    answer.split("\r\n").filter(|line| !line.starts_with("date: ")).collect::<Vec<_>>().join("\r\n")
}

/// Every request of the wire, on one message with two files and its answer.
#[tokio::test(start_paused = true)]
async fn every_request_of_the_wire_does_its_work() {
    let world = World::new().await;
    let (a, b, c) = (world.agent("vm-1", &["vm-2", "vm-3"]), world.agent("vm-2", &["vm-1"]), world.agent("vm-3", &["vm-1"]));
    let presented = a.present().await.expect("a good token");
    assert_eq!((presented.name.as_str(), presented.waiting), ("vm-1", 0));
    assert!(presented.now.abs_diff(world.now()) <= 1 && presented.exp.abs_diff(T0 + TOKEN_TTL_S) <= 5);

    let (notes, picture) = (b"# Notes\n\nAll good.\n".to_vec(), [vec![0u8, 1, 2, 0xff], vec![7; 9_000]].concat());
    let files = vec![a.upload("notes.md", &notes).await, a.upload("picture.png", &picture).await];
    let mut ears = b.listen().await;
    let message = NewMessage { kind: Kind::Markdown, files, ..new(&["vm-2", "vm-3"], "**Done**: see the \"notes\" \u{1f600}") };
    let stored = a.send(&message).await.expect("stored");
    assert_eq!((stored.number, stored.expires_at), (1, stored.stored_at + WAIT_S));

    let got = ears.message().await;
    assert_eq!((got.number, got.from.as_str(), got.to.len(), got.kind, &got.text), (1, "vm-1", 0, Kind::Markdown, &message.text));
    assert_eq!((got.reply_to, got.state, got.again, got.stored_at), (None, Some(State::Stored), false, stored.stored_at));
    let shown: Vec<_> = got.files.iter().map(|f| (f.index, f.name.as_str(), f.size, f.sha256.clone())).collect();
    assert_eq!(shown, [(1, "notes.md", notes.len() as u64, sha256(&notes)), (2, "picture.png", picture.len() as u64, sha256(&picture))]);

    assert_eq!(b.report(1, State::Handed).await.expect("reported").state, State::Handed);
    let states = |of: ai_env_messenger::wire::Status| of.receivers.into_iter().map(|r| (r.name, r.state)).collect::<Vec<_>>();
    assert_eq!(states(a.status(1).await.expect("a status")), [("vm-2".into(), State::Handed), ("vm-3".into(), State::Stored)]);
    for (k, bytes) in [(1, &notes), (2, &picture)] {
        let (what, body) = b.fetch(1, k).await.expect("the file");
        assert_eq!((&what, &body[..]), (&got.files[k as usize - 1], &bytes[..]));
    }

    // The answer names the message by the number that its receiver knows, and its sender gets his own.
    assert_eq!(b.send(&NewMessage { reply_to: Some(1), ..new(&["vm-1"], "Thanks.") }).await.expect("stored").number, 2);
    let waiting = a.waiting().await;
    assert_eq!((waiting.messages.len(), waiting.messages[0].number, waiting.messages[0].from.as_str(), waiting.more), (1, 2, "vm-2", false));
    let answer = a.read(2).await.expect("the answer");
    assert_eq!((answer.text.as_str(), answer.reply_to), ("Thanks.", Some(1)));
    let own = a.read(1).await.expect("his own message");
    assert_eq!((own.to, own.state), (vec!["vm-2".to_string(), "vm-3".into()], None));

    assert_eq!(b.report(1, State::WaitingOwner).await.expect("reported").state, State::WaitingOwner);
    assert_eq!(b.report(1, State::Confirmed).await.expect("reported").state, State::Confirmed);
    assert_eq!(b.report(1, State::Failed).await.expect_err("it has ended").code, Code::BadState);
    assert_eq!(c.read(1).await.expect("the same message").text, message.text);
    assert!(b.waiting().await.messages.is_empty() && c.waiting().await.messages.len() == 1);

    // S3 has all of it, in the message's own folder.
    let id = world.cloud.items("BOX#vm-1").into_iter().find(|(sk, _)| sk.ends_with("0001")).expect("the entry").1["id"].as_str().expect("an id").to_string();
    world.until("the record", |w| w.record_of(&id).len() == 9).await;
    let record = world.record_of(&id);
    assert_eq!(record[..3], ["file-1", "file-2", "message.json"]);
    for step in ["stored", "handed", "fetched-1", "fetched-2", "waiting_owner", "confirmed"] {
        assert_eq!(record.iter().filter(|key| key.starts_with("step-vm-") && key.ends_with(&format!("-{step}.json"))).count(), 1, "{step}: {record:?}");
    }
    assert!(world.cloud.refused().is_empty(), "AWS refused nothing: {:?}", world.cloud.refused());
}

#[tokio::test(start_paused = true)]
async fn a_message_reaches_a_listening_an_absent_and_a_returning_receiver() {
    let world = World::new().await;
    let (a, b) = (world.agent("vm-1", &["vm-2"]), world.agent("vm-2", &["vm-1"]));
    // Nobody listens.
    for text in ["one", "two"] {
        a.send(&new(&["vm-2"], text)).await.expect("stored");
    }
    let mut ears = b.listen().await;
    let (one, two) = (ears.message().await, ears.message().await);
    assert_eq!([(one.number, one.text, one.again), (two.number, two.text, two.again)], [(1, "one".into(), false), (2, "two".into(), false)]);
    // Now somebody does.
    a.send(&new(&["vm-2"], "three")).await.expect("stored");
    assert_eq!(ears.message().await.number, 3);
    ears.quiet().await;
    b.report(1, State::Handed).await.expect("reported");
    b.report(2, State::Handed).await.expect("reported");
    b.report(2, State::Confirmed).await.expect("reported");
    // It comes back: what it had and did not end comes first and says so, then what it never took, and nothing twice.
    drop(ears);
    let mut ears = b.listen().await;
    let (one, three) = (ears.message().await, ears.message().await);
    assert_eq!([(one.number, one.again), (three.number, three.again)], [(1, true), (3, false)]);
    ears.quiet().await;
}

/// Each code of a refusal, but those of S3's and DynamoDB's faults, of the owner's entries and of the switch.
#[tokio::test(start_paused = true)]
async fn every_refusal_says_what_it_is_and_sends_nothing() {
    let world = World::new().await;
    let (a, b) = (world.agent("vm-1", &["vm-2", "vm-3"]), world.agent("vm-2", &["vm-1"]));
    b.present().await.expect("a good token");
    let code = |result: Result<_, ai_env_messenger::wire::ErrorInfo>| result.map(|_: ai_env_messenger::wire::Stored| ()).expect_err("a refusal");
    let of = async |new: NewMessage| code(a.send(&new).await);

    // What is asked for.
    let refused = of(new(&["vm-9"], "x")).await;
    assert_eq!((refused.code, refused.name.as_deref()), (Code::NotAllowed, None));
    assert!(!refused.text.contains("vm-9"), "{}", refused.text);
    let long = "x".repeat(TEXT_MAX + 1);
    assert_eq!(of(new(&["vm-2"], &long)).await.code, Code::TooLarge);
    assert_eq!(a.post("/v1/files", &json!({"files": vec![json!({"name": "a", "size": 1, "sha256": sha256(b"a")}); 2]})).await.error().code, Code::BadRequest);
    assert_eq!(of(NewMessage { kind: Kind::Json, ..new(&["vm-2"], "{\"a\":") }).await.code, Code::BadJson);
    assert_eq!(of(new(&["vm-2"], &password_line())).await.code, Code::SecretFound);
    assert_eq!(of(new(&["vm-2"], &format!("use this: {}", b.token))).await.code, Code::SecretFound);
    assert_eq!(of(NewMessage { files: vec![uuid::Uuid::now_v7().to_string()], ..new(&["vm-2"], "x") }).await.code, Code::FileMissing);
    assert_eq!(of(NewMessage { reply_to: Some(7), ..new(&["vm-2"], "x") }).await.code, Code::NoSuchMessage);
    assert_eq!(a.read(1).await.expect_err("nothing there").code, Code::NoSuchMessage);
    assert_eq!(a.post("/v1/messages", &json!({"id": "x", "to": ["vm-2"], "kind": "text", "text": "x", "colour": "red"})).await.error().code, Code::BadRequest);
    for fresh in [json!(1), json!(true), json!("again")] {
        assert_eq!(a.post("/v1/present", &json!({"fresh": fresh})).await.error().code, Code::BadRequest);
    }
    let head = |method: &str, path: &str, more: &str| format!("{method} {path} HTTP/1.1\r\nhost: ai-env-relay\r\nauthorization: Bearer {}\r\n{more}\r\n", a.token);
    let answer = raw(&a, &head("POST", "/v1/present", "ai-env-msg: 2\r\ncontent-length: 2\r\n")).await;
    assert!(answer.starts_with("HTTP/1.1 422 ") && answer.contains("update ai-env"), "{answer}");
    let answer = raw(&a, &head("POST", "/v1/messages", &format!("ai-env-msg: 1\r\ncontent-length: {}\r\n", BODY_MAX + 1))).await;
    assert!(answer.starts_with("HTTP/1.1 413 ") && answer.contains("too_large"), "{answer}");
    assert!(raw(&a, &head("GET", "/v1/nothing", "ai-env-msg: 1\r\n")).await.starts_with("HTTP/1.1 404 "));
    assert!(raw(&a, &head("GET", "/v1/present", "ai-env-msg: 1\r\n")).await.starts_with("HTTP/1.1 405 "));
    assert!(world.received("vm-2").is_empty() && world.cloud.objects("record/").iter().all(|key| key.starts_with("record/other/")), "nothing was sent");

    // What was sent before.
    let first = new(&["vm-2"], "x");
    assert_eq!(a.send(&first).await.expect("stored").number, 1);
    assert_eq!(a.send(&first).await.expect("the same answer").number, 1);
    assert_eq!(of(NewMessage { text: "y".into(), ..first.clone() }).await.code, Code::IdReused);
    b.report(1, State::Confirmed).await.expect("reported");
    assert_eq!(b.report(1, State::Handed).await.expect_err("it has ended").code, Code::BadState);
    assert_eq!(b.status(1).await.expect_err("only its sender asks for this").code, Code::NoSuchMessage);

    // Too much.
    let few = world.agent_of(ai_env_messenger::token::Claims { per_hour: 2, ..claims("vm-4", &["vm-3"], world.now()) });
    for _ in 0..2 {
        few.send(&new(&["vm-3"], "x")).await.expect("stored");
    }
    let refused = few.send(&new(&["vm-3"], "x")).await.expect_err("it rests");
    assert_eq!((refused.code, refused.name.as_deref()), (Code::Paused, Some("vm-3")));
    assert!(refused.until.is_some_and(|until| until.abs_diff(world.now() + 3_600) <= 5), "{refused:?}");
    let hundred = json!({"files": [{"name": "a", "size": 100_000_000, "sha256": sha256(b"a")}]});
    let big = world.agent("vm-5", &["vm-3"]);
    for _ in 0..10 {
        assert_eq!(big.post("/v1/files", &hundred).await.status, 200);
    }
    let refused = big.announce("a", b"a").await.expect_err("used up");
    assert_eq!((refused.code, refused.until), (Code::FilesUsedUp, Some((T0 / 86_400 + 1) * 86_400)));
    world.freeze(true);
    let eager = world.agent("vm-6", &["vm-3"]);
    for n in 0..21 {
        let answer = eager.get("/v1/messages/1").await.error();
        assert_eq!(answer.code, if n < 20 { Code::NoSuchMessage } else { Code::Busy }, "{n}");
    }
    world.freeze(false);
}

#[tokio::test(start_paused = true)]
async fn an_inbox_takes_fifty_messages_and_says_so() {
    let world = World::new().await;
    let to = ["vm-3", "vm-2"];
    let a = world.agent_of(ai_env_messenger::token::Claims { per_hour: 3_600, ..claims("vm-1", &to, world.now()) });
    let b = world.agent("vm-2", &["vm-1"]);
    for n in 1..=50 {
        if n % 20 == 0 {
            world.pass(5).await;
        }
        assert_eq!(a.send(&new(&["vm-2"], "x")).await.expect("stored").number, n);
    }
    let refused = a.send(&new(&["vm-2"], "x")).await.expect_err("full");
    assert_eq!((refused.code, refused.name.as_deref()), (Code::InboxFull, Some("vm-2")));
    assert_eq!(a.send(&new(&to, "x")).await.expect_err("one of two").code, Code::InboxFull);
    assert!(world.received("vm-3").is_empty(), "all or none");
    b.report(9, State::Confirmed).await.expect("reported");
    assert_eq!(a.send(&new(&to, "x")).await.expect("stored").number, 51);
    let page = b.waiting().await;
    assert_eq!((page.messages.len(), page.more), (50, false));
}

/// Whatever is wrong with a token that has no good signature, the answer is one: the same bytes. What the right key signed is
/// told what it is.
#[tokio::test(start_paused = true)]
async fn a_refused_token_learns_no_more_than_that() {
    let world = World::new().await;
    let a = world.agent("vm-1", &["vm-2"]);
    a.present().await.expect("a good token");
    let head = |auth: &str| format!("GET /v1/messages/1 HTTP/1.1\r\nhost: ai-env-relay\r\nai-env-msg: 1\r\n{auth}\r\n");
    let bearer = |token: &str| head(&format!("authorization: Bearer {token}\r\n"));
    let refused = raw(&a, &head("")).await;
    assert!(refused.starts_with("HTTP/1.1 401 ") && refused.contains("\"token_refused\"") && refused.contains("connection: close"), "{refused}");

    let mine = claims("vm-1", &["vm-2"], world.now() + 1);
    let mut forged = a.token.clone().into_bytes();
    let last = forged.len() - 9;
    forged[last] = if forged[last] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).expect("text");
    let stranger = sign(&test_mldsa_key(21), &mine);
    let unused = sign(&test_mldsa_key(21), &claims("nobody", &["vm-2"], world.now()));
    let other_relay = sign(&test_mldsa_key(20), &ai_env_messenger::token::Claims { aud: ai_env_messenger::token::audience("other"), ..mine.clone() });
    let early = sign(&test_mldsa_key(20), &claims("vm-1", &["vm-2"], world.now() + 3_600));
    let agents = common::rig::agent();
    let twice = head(&format!("authorization: Bearer {0}\r\nauthorization: Bearer {0}\r\n", a.token));
    let basic = head("authorization: Basic eDp5\r\n");
    for request in [bearer(&forged), bearer(&stranger), bearer(&unused), bearer(&other_relay), bearer(&early), bearer(&agents), bearer("x"), twice, basic] {
        assert_eq!(raw(&a, &request).await, refused, "{request}");
    }
    // The messenger's token opens no source: the two kinds are apart in this direction too.
    let mut client = world.rig().client().await;
    let session = world.rig().token("g-all");
    let refusal = common::rig::call_as(&mut client, &session, &a.token, "example.alpha", "get").await.expect_err("refused");
    assert_eq!(refusal.code(), tonic::Code::Unauthenticated);

    let ended = world.agent_of(claims("vm-1", &["vm-2"], world.now() - TOKEN_TTL_S - 120));
    assert_eq!(ended.present().await.expect_err("it has ended").code, Code::TokenEnded);
    assert_eq!(a.present().await.expect("all of this changed nothing").waiting, 0);
}

/// Files: one with a secret, one that changed behind S3's back, one that S3 does not copy in time. Nothing is sent, and the
/// same message goes with a good file.
#[tokio::test(start_paused = true)]
async fn a_message_goes_with_checked_files_or_not_at_all() {
    let world = World::new().await;
    let (a, b) = (world.agent("vm-1", &["vm-2"]), world.agent("vm-2", &["vm-1"]));
    let big = |inside: &str| [vec![b'a'; 100_000], b"\n".to_vec(), inside.as_bytes().to_vec(), vec![b'b'; 100_000]].concat();
    let line = password_line();

    let secret = a.announce("log.txt", &big(&line)).await.expect("a place").upload;
    let refused = a.bring(&secret, &big(&line)).await.expect_err("a secret");
    assert_eq!(refused.code, Code::SecretFound);
    assert!(world.cloud.objects("upload/").is_empty(), "S3 has nothing of it");
    assert_eq!(a.send(&NewMessage { files: vec![secret], ..new(&["vm-2"], "the log") }).await.expect_err("no such file").code, Code::FileMissing);
    assert!(!refused.text.contains(line.split('=').nth(1).expect("a value").trim()), "{}", refused.text);

    let changed = a.upload("a.txt", &big("")).await;
    world.cloud.damage(&format!("upload/vm-1/{changed}"));
    a.send(&NewMessage { files: vec![changed], ..new(&["vm-2"], "x") }).await.expect_err("its copy is not what was announced");
    let changed = a.upload("a.txt", b"before").await;
    let announced = json!({"file": "a.txt", "size": 6, "sha256": sha256(b"behind"), "ttl": world.now() + 1_000, "found": ""});
    world.cloud.put("UPLOAD#vm-1", &changed, announced);
    assert_eq!(a.send(&NewMessage { files: vec![changed], ..new(&["vm-2"], "x") }).await.expect_err("it changed").code, Code::FileMissing);
    // Another agent's upload is none of this one's.
    let others = b.upload("b.txt", b"b").await;
    assert_eq!(a.send(&NewMessage { files: vec![others], ..new(&["vm-2"], "x") }).await.expect_err("not his").code, Code::FileMissing);
    // Not one byte more or other than was announced gets in.
    let up = a.announce("a.txt", b"abc").await.expect("a place").upload;
    for other in [&b"abd"[..], b"ab", b"abcd"] {
        assert_eq!(a.bring(&up, other).await.expect_err("not that").code, Code::FileMissing);
    }

    let good = a.upload("good.txt", &big("")).await;
    let message = NewMessage { files: vec![good], ..new(&["vm-2"], "good") };
    world.cloud.trouble(Service::S3, "HEAD upload/", Trouble::Late(Duration::from_secs(3_600)), 1_000);
    let (sent, ()) = tokio::join!(a.send(&message), world.pass(125));
    assert_eq!(sent.expect_err("S3 hangs").code, Code::StoreFault);
    assert!(world.received("vm-2").is_empty(), "nothing was sent");
    world.cloud.trouble_ends();
    assert_eq!(a.send(&message).await.expect("stored").number, 1);
    assert_eq!(b.read(1).await.expect("the message").files.len(), 1);
}

/// The line that a request begins with, and its headers, for a body of `len` bytes.
fn head(agent: &Agent, line: &str, len: usize) -> String {
    let length = if len > 0 { format!("content-length: {len}\r\n") } else { String::new() };
    format!("{line} HTTP/1.1\r\nhost: ai-env-relay\r\nai-env-msg: 1\r\nauthorization: Bearer {}\r\n{length}\r\n", agent.token)
}

/// An upload and a download that end in their middle, whoever ends them: nothing is taken for the whole file, the place is
/// free, and the same again goes through.
#[tokio::test(start_paused = true)]
async fn a_file_that_breaks_off_is_brought_and_fetched_again() {
    let world = World::new().await;
    let (a, b) = (world.agent("vm-1", &["vm-2"]), world.agent("vm-2", &["vm-1"]));
    let file: Vec<u8> = (0..1_000_000u32).map(|n| (n % 251) as u8).collect();
    let ends = |world: &World| {
        let log = std::fs::read_to_string(world.dir.path().join("messenger.log")).unwrap_or_default();
        let lines = log.lines().filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok()).filter(|line| line["ev"] == "transfer");
        lines.map(|line| (line["way"].as_str().expect("a way").to_string(), line["end"].as_str().expect("an end").to_string())).collect::<Vec<_>>()
    };
    let last = async |way: &str, end: &str, n: usize| {
        world.until("the transfer's line", |w| ends(w).len() == n).await;
        assert_eq!(ends(&world)[n - 1], (way.to_string(), end.to_string()));
    };

    let upload = a.announce("a.bin", &file).await.expect("a place").upload;
    let mut stream = a.dial().await.expect("a connection");
    stream.write_all(head(&a, &format!("PUT /v1/files/{upload}"), file.len()).as_bytes()).await.expect("sent");
    stream.write_all(&file[..500_000]).await.expect("sent");
    drop(stream);
    last("in", "cut", 1).await;
    assert!(world.cloud.objects("upload/").is_empty());
    let message = NewMessage { files: vec![upload.clone()], ..new(&["vm-2"], "see the file") };
    assert_eq!(a.send(&message).await.expect_err("it is not there").code, Code::FileMissing);
    a.bring(&upload, &file).await.expect("it is there");
    last("in", "done", 2).await;
    assert_eq!(a.send(&message).await.expect("stored").number, 1);

    // S3 breaks off: the receiver has a part of it, and its connection ends.
    world.cloud.trouble(Service::S3, "GET record/", Trouble::Cut, 1);
    b.try_fetch(1, 1).await.expect_err("a part of it");
    last("out", "store", 3).await;
    // The receiver itself goes away.
    let mut stream = b.dial().await.expect("a connection");
    stream.write_all(head(&b, "GET /v1/messages/1/files/1", 0).as_bytes()).await.expect("sent");
    stream.read_exact(&mut [0; 100_000]).await.expect("a part of it");
    drop(stream);
    last("out", "cut", 4).await;
    let (what, bytes) = b.fetch(1, 1).await.expect("the file");
    assert!(what.sha256 == sha256(&file) && bytes == file);
    last("out", "done", 5).await;
}

/// Each call of a send with a file meets each fault three times, as often as the relay asks. The sender hears that it was
/// not stored, or no answer at all, and sends the same again: the receiver gets one message, with the next number.
#[tokio::test(start_paused = true)]
async fn no_fault_of_aws_loses_a_message_or_brings_it_twice() {
    let world = World::new().await;
    let many = |name: &str, to: &str| world.agent_of(ai_env_messenger::token::Claims { per_hour: 3_600, ..claims(name, &[to], world.now()) });
    let (a, b) = (many("vm-1", "vm-2"), many("vm-2", "vm-1"));
    let mut ears = b.listen().await;
    let message = |upload: String, n: u64| NewMessage { files: vec![upload], ..new(&["vm-2"], &format!("message {n}")) };

    let first = message(a.upload("a.txt", b"some text").await, 1);
    let before = world.cloud.calls().len();
    a.send(&first).await.expect("stored");
    world.until("the first step", |w| w.cloud.calls().iter().any(|c| c.contains("/step-"))).await;
    let clean = world.cloud.calls().split_off(before);
    assert_eq!(ears.message().await.number, 1);

    let steps = [
        (Service::Table, "GetItem SEND#"), (Service::Table, "GetItem UPLOAD#"), (Service::S3, "HEAD upload/"), (Service::S3, "COPY record/"), (Service::S3, "/message.json"),
        (Service::Table, "GetItem NAMES/vm-2"), (Service::Table, "GetItem PAIR#"), (Service::Table, "PutItem MSG#"), (Service::Table, "TransactWriteItems"), (Service::S3, "/step-"),
    ];
    let mut n = 1;
    for (service, step) in steps {
        assert!(clean.iter().any(|call| call.contains(step)), "{step} is no call of a send: {clean:#?}");
        for trouble in [Trouble::HangUp, Trouble::Lost, Trouble::Status(500, "InternalError"), Trouble::Garbage] {
            n += 1;
            let message = message(a.upload("a.txt", b"some text").await, n);
            world.cloud.trouble(service, step, trouble.clone(), 3);
            let mut tries = 0;
            let stored = loop {
                tries += 1;
                match a.send(&message).await {
                    Ok(stored) => break stored,
                    Err(refused) => assert!([Code::StoreFault, Code::FileMissing, Code::FileUnchecked].contains(&refused.code) && tries < 4, "{step}, {trouble:?}: {refused:?}"),
                }
            };
            assert_eq!(stored.number, n, "{step}, {trouble:?}");
            let got = ears.message().await;
            assert_eq!((got.number, got.text), (n, format!("message {n}")), "{step}, {trouble:?}");
            world.cloud.trouble_ends();
            // The report's own step, with the same fault.
            world.cloud.trouble(Service::S3, "-confirmed.json", trouble.clone(), if n % 2 == 0 { 3 } else { 0 });
            let mut tries = 0;
            while let Err(refused) = b.report(n, State::Confirmed).await {
                tries += 1;
                assert!(refused.code == Code::StoreFault && tries < 3, "{trouble:?}: {refused:?}");
            }
            world.cloud.trouble_ends();
            world.pass(1).await;
        }
    }
    ears.quiet().await;
    let states = world.received("vm-2");
    assert_eq!(states.len() as u64, n);
    // Everything is in S3 as well, the steps that nobody waited for included.
    world.until("the record is complete", |w| w.status().messenger_waiting == 0).await;
    let steps = |word: &str| world.cloud.objects("record/").iter().filter(|key| key.ends_with(word)).count() as u64;
    assert_eq!((steps("-stored.json"), steps("-confirmed.json"), steps("/message.json"), world.status().messenger_lost), (n, n - 1, n, 0));
}

/// An orderly stop, a crash between two messages and a crash in the middle of a send, each at another place: after the start
/// the same request gives the one number, and every message comes once.
#[tokio::test(start_paused = true)]
async fn a_restart_loses_no_message_and_repeats_none() {
    let mut world = World::new().await;
    let (a, b) = (world.agent("vm-1", &["vm-2"]), world.agent("vm-2", &["vm-1"]));
    a.send(&new(&["vm-2"], "message 1")).await.expect("stored");
    world.stop().await;
    assert_eq!(world.state("running"), None);
    world.start().await;
    world.open().await;
    a.send(&new(&["vm-2"], "message 2")).await.expect("stored");
    let mut n = 2;
    for (service, call) in [(Service::S3, "/message.json"), (Service::Table, "PutItem MSG#"), (Service::Table, "TransactWriteItems")] {
        // The work is done at AWS, and the relay dies before it hears of it.
        n += 1;
        let message = new(&["vm-2"], &format!("message {n}"));
        world.cloud.trouble(service, call, Trouble::Late(Duration::from_secs(3_600)), 1);
        let before = world.cloud.calls().len();
        {
            let sending = a.try_post("/v1/messages", &message);
            tokio::pin!(sending);
            tokio::select! {
                answer = &mut sending => panic!("{answer:?}"),
                () = world.until(call, |w| w.cloud.calls()[before..].iter().any(|c| c.contains(call))) => {}
            }
        }
        world.crash().await;
        assert!(world.state("running").is_some(), "a crash leaves it behind");
        world.cloud.trouble_ends();
        world.start_after_one_crash().await;
        world.open().await;
        assert_eq!(a.send(&message).await.expect("the same again").number, n, "{call}");
        assert_eq!(a.send(&message).await.expect("and again").number, n, "{call}");
    }
    let mut ears = b.listen().await;
    for k in 1..=n {
        let got = ears.message().await;
        assert_eq!((got.number, got.text), (k, format!("message {k}")));
    }
    ears.quiet().await;
    // Handed over in one process, ended in the next.
    b.report(1, State::Handed).await.expect("reported");
    b.report(2, State::Confirmed).await.expect("reported");
    world.crash().await;
    assert!(ears.event().await.is_none(), "cut without a word");
    world.start_after_one_crash().await;
    world.open().await;
    let mut ears = b.listen().await;
    let numbers = [ears.message().await, ears.message().await, ears.message().await, ears.message().await].map(|m| (m.number, m.again));
    assert_eq!(numbers, [(1, true), (3, false), (4, false), (5, false)]);
    ears.quiet().await;
}

/// The port is there only while all is there that it needs, and it closes within seconds, with a last line for each listener.
#[tokio::test(start_paused = true)]
async fn the_port_is_open_only_while_everything_is_there() {
    let written = Written::default();
    let log = written.clone();
    let _guard = tracing::subscriber::set_default(ai_env_relay::reqlog::log_subscriber(None, 60_000, move || log.clone()));
    let mut world = World::closed().await;
    world.start_without(&[TLS_FILE], Wanted::Yes(world.settings())).await;
    let (a, b) = (world.agent("vm-1", &["vm-2"]), world.agent("vm-2", &["vm-1"]));
    // No switch was ever set.
    world.shut("switched off").await;
    assert!(TcpStream::connect(world.addr).await.is_err());
    assert_eq!(world.state("running"), None);
    world.switch(true);
    world.shut("certificate").await;
    let pem = common::rig::Rig::start().await.read(TLS_FILE);
    world.rig().write(TLS_FILE, &pem);
    world.open().await;
    assert!(world.state("running").is_some());
    hear_the_relay();
    let before = written.lines().len();

    type Change = fn(&World, bool);
    let changes: [(&str, Change, u64); 3] = [
        ("switched off", |w, on| w.switch(on), 12),
        ("aws.json cannot be read", |w, on| w.keys(on), 7),
        ("too old", |w, on| w.lists(on), 900 + 7),
    ];
    for (n, (why, change, within)) in (1..).zip(changes) {
        let mut ears = b.listen().await;
        let at = world.now();
        change(&world, false);
        world.pass(within.saturating_sub(30)).await;
        assert_eq!(ears.bye().await, Code::Off, "{why}");
        world.shut(why).await;
        world.until("the port is closed", |w| w.state("running").is_none()).await;
        assert!(world.now() - at <= within + 3, "{why}: {} s", world.now() - at);
        assert!(TcpStream::connect(world.addr).await.is_err(), "{why}: the port is closed");
        // The relay's other faces do not know of it.
        assert!(world.rig().app.bound().is_some() && world.status().tls_loaded);
        change(&world, true);
        world.open().await;
        a.send(&new(&["vm-2"], "after")).await.expect("stored");
        let mut ears = b.listen().await;
        assert_eq!(ears.message().await.number, n);
        b.report(n, State::Confirmed).await.expect("reported");
        drop(ears);
        world.pass(60).await;
    }
    // Each change is one line in relay.log, however often the reason was looked at.
    let lines = written.lines().split_off(before);
    let times = |what: &str| lines.iter().filter(|line| line.contains(what)).count();
    let expected = [("its port is open", 3), ("its port is closed", 3), ("closed: switched off", 1), ("closed: aws.json", 1), ("closed: the key ring", 1), ("messenger: ", 7)];
    assert_eq!(expected.map(|(what, _)| (what, times(what))), expected, "{lines:#?}");
}

/// A crash that nobody could write down would not be counted: without its state folder the port stays closed.
#[tokio::test(start_paused = true)]
async fn without_its_state_folder_the_port_stays_closed() {
    let mut world = World::closed().await;
    world.start().await;
    world.shut("switched off").await;
    let running = world.settings().state_dir.join("running");
    std::fs::create_dir(&running).expect("something that is no file");
    world.switch(true);
    world.shut("its state folder cannot be written").await;
    assert!(TcpStream::connect(world.addr).await.is_err());
    std::fs::remove_dir(&running).expect("removed");
    world.open().await;
    assert!(running.is_file());
}

/// Two crashes within ten minutes hold the messenger back over every restart, until its owner switches it on anew. The relay
/// serves all the time. Orderly ends and crashes far apart do not count.
#[tokio::test(start_paused = true)]
async fn after_two_crashes_it_waits_for_its_owner_and_the_relay_goes_on() {
    let mut world = World::new().await;
    let a = world.agent("vm-1", &["vm-2"]);
    for _ in 0..3 {
        world.stop().await;
        world.start().await;
        world.open().await;
    }
    for _ in 0..2 {
        world.crash().await;
        world.start().await;
        world.open().await;
        world.pass(601).await;
    }
    world.crash().await;
    world.start().await;
    world.open().await;
    world.pass(590).await;
    world.crash().await;
    for _ in 0..2 {
        // The old switch says "on", and that is not enough.
        let calls = world.cloud.calls().len();
        world.start().await;
        world.shut("held back").await;
        world.pass(130).await;
        assert_eq!(world.status().messenger, "off");
        // What is stored may be what ended it: the table is read for the owner's entries alone, every ten seconds.
        let calls = world.cloud.calls().split_off(calls);
        assert!((12..=14).contains(&calls.iter().filter(|call| call.starts_with("Table ")).count()), "{calls:#?}");
        assert!(TcpStream::connect(world.addr).await.is_err());
        let _worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
        let session = world.rig().token("g-all");
        answered(call(&mut world.rig().client().await, &session, "example.alpha", "get", b"{}").await).await;
        world.stop().await;
    }
    world.start().await;
    world.shut("held back").await;
    world.switch(true);
    world.open().await;
    a.present().await.expect("it serves");
    world.crash().await;
    world.start().await;
    world.open().await;
}

#[tokio::test(start_paused = true)]
async fn a_blocked_name_is_out_at_once_and_a_released_one_needs_a_new_token() {
    let world = World::new().await;
    let (a, b) = (world.agent("vm-1", &["vm-2"]), world.agent("vm-2", &["vm-1"]));
    let mut ears = b.listen().await;
    b.send(&new(&["vm-1"], "before the block")).await.expect("stored");
    let at = world.now();
    world.cloud.put("CONTROL", "NAME#vm-2", json!({"at": at, "released": 0}));
    assert_eq!(ears.bye().await, Code::TokenRevoked);
    assert!(world.now() - at <= 12);
    assert_eq!(b.present().await.expect_err("blocked").code, Code::TokenRevoked);
    // A new token does not help, and what it sent is not given out.
    world.pass(5).await;
    assert_eq!(world.agent("vm-2", &["vm-1"]).present().await.expect_err("blocked").code, Code::TokenRevoked);
    assert_eq!(a.waiting().await.messages.len(), 0);
    let mut hears = a.listen().await;
    hears.quiet().await;
    // To write to it is no fault: its owner may release it.
    assert_eq!(a.send(&new(&["vm-2"], "are you there?")).await.expect("stored").number, 2);

    world.cloud.put("CONTROL", "NAME#vm-2", json!({"at": at, "released": world.now()}));
    assert_eq!(hears.message().await.text, "before the block");
    assert_eq!(b.present().await.expect_err("the old token").code, Code::TokenRevoked);
    let b = world.agent("vm-2", &["vm-1"]);
    assert_eq!(b.listen().await.message().await.text, "are you there?");

    // One token on the relay's own list, as for the data sources.
    b.report(2, State::Confirmed).await.expect("reported");
    let mut ears = b.listen().await;
    world.rig().write_revoked(&[RevokedEntry { jti: Some(b.jti.clone()), exp: Some(world.now() + TOKEN_TTL_S), kid: None }]);
    assert_eq!(ears.bye().await, Code::TokenRevoked);
    assert_eq!(b.present().await.expect_err("revoked").code, Code::TokenRevoked);
}

#[tokio::test(start_paused = true)]
async fn a_newer_token_ends_the_older_one_also_over_a_restart() {
    let mut world = World::new().await;
    let old = world.agent("vm-1", &["vm-2"]);
    let mut ears = old.listen().await;
    world.pass(5).await;
    let newer = world.agent("vm-1", &["vm-2"]);
    newer.present().await.expect("a good token");
    assert_eq!(ears.bye().await, Code::TokenReplaced);
    assert_eq!(old.present().await.expect_err("replaced").code, Code::TokenReplaced);
    assert_eq!(old.try_listen().await.err().map(|e| e.code), Some(Code::TokenReplaced));
    world.stop().await;
    world.start().await;
    world.open().await;
    assert_eq!(old.present().await.expect_err("still replaced").code, Code::TokenReplaced);
    // The same name twice: the later listener has it.
    let mut first = newer.listen().await;
    let mut second = newer.listen().await;
    assert_eq!(first.bye().await, Code::Elsewhere);
    assert!(matches!(second.next().await, Some(Event::Tick)));
}

/// Who has a name in its list cannot learn whether anybody uses it: the same bytes, and the same calls at AWS, which are the
/// time that an answer takes.
#[tokio::test(start_paused = true)]
async fn a_name_in_use_looks_like_an_unused_one() {
    let world = World::new().await;
    world.agent("used-1", &["vm-1"]).present().await.expect("a good token");
    let _listens = world.agent("used-2", &["vm-1"]).listen().await;
    world.agent("used-3", &["vm-1"]).send(&new(&["vm-1"], "x")).await.expect("stored");
    world.freeze(true);
    let mut seen: Vec<(String, Vec<Vec<String>>)> = Vec::new();
    for (n, name) in ["used-1", "used-2", "used-3", "nobody"].into_iter().enumerate() {
        let a = world.agent_of(ai_env_messenger::token::Claims { per_hour: 1, ..claims(&format!("asks-{n}"), &[name], world.now()) });
        let (mut answers, mut calls) = (String::new(), Vec::new());
        let mut ask = |answer: common::post::Answer, before: usize| {
            let headers: Vec<_> = answer.headers.iter().filter(|(name, _)| *name != "date").map(|(n, v)| format!("{n}: {v:?}")).collect();
            answers.push_str(&format!("{} {headers:?} {}\n", answer.status, String::from_utf8_lossy(&answer.body)));
            // The record's queue and the receiver's own listener work beside the answer.
            let others = |call: &&String| !(call.contains("/step-") || call.contains(" record/other/") || **call == "Table Query" || call.contains("GetItem MSG#"));
            calls.push(world.cloud.calls()[before..].iter().filter(others).map(|call| call.split(['#', '/']).next().unwrap_or(call).to_string()).collect());
        };
        let before = world.cloud.calls().len();
        ask(a.post("/v1/present", &json!({})).await, before);
        let first = new(&[name], "x");
        for message in [&first, &new(&[name], "it rests"), &first] {
            let before = world.cloud.calls().len();
            ask(a.post("/v1/messages", message).await, before);
        }
        let before = world.cloud.calls().len();
        ask(a.get("/v1/messages/1/status").await, before);
        seen.push((answers.replace(name, "NAME").replace(&a.name, "ASKS"), calls));
    }
    world.freeze(false);
    assert!(seen[3].0.contains("\"paused\"") && seen[3].0.contains("\"stored\""), "{}", seen[3].0);
    for (n, (answers, calls)) in seen[..3].iter().enumerate() {
        assert_eq!(answers, &seen[3].0);
        // The second one's listener reads the table beside the answer.
        assert!(n == 1 || calls == &seen[3].1, "{calls:#?} {:#?}", seen[3].1);
    }
}

/// The end of the relay while S3 hangs and somebody reads nothing: a last line, all within the relay's five seconds, and no
/// crash in the count.
#[tokio::test(start_paused = true)]
async fn the_relays_end_is_orderly_whatever_hangs() {
    let mut world = World::new().await;
    let (a, b) = (world.agent("vm-1", &["vm-2"]), world.agent("vm-2", &["vm-1"]));
    let mut ears = b.listen().await;
    world.cloud.trouble(Service::S3, "PUT", Trouble::Late(Duration::from_secs(3_600)), 1_000);
    let hangs = tokio::spawn(async move { a.try_post("/v1/messages", &new(&["vm-2"], "x")).await });
    world.until("S3 hangs", |w| w.cloud.calls().iter().any(|c| c.contains("/message.json"))).await;
    let took = world.stop().await;
    assert!(took <= Duration::from_secs(5), "{took:?}");
    assert_eq!(ears.bye().await, Code::Off);
    assert!(hangs.await.expect("no panic").is_err(), "cut: the same request again finds the message or not");
    assert_eq!((world.state("running"), world.state("ends")), (None, None));
    assert!(TcpStream::connect(world.addr).await.is_err());
    world.cloud.trouble_ends();
    world.start().await;
    world.open().await;
}

/// Without its settings there is nothing of it; with bad ones, or a log or a folder that cannot be, the relay runs as always
/// and says why the messenger does not.
#[tokio::test(start_paused = true)]
async fn whatever_is_wrong_with_it_the_relay_serves() {
    let mut world = World::closed().await;
    world.switch(true);
    let settings = world.settings();
    std::fs::create_dir(world.dir.path().join("a-folder")).expect("a folder");
    let (mut no_log, mut no_state, mut no_port) = (settings.clone(), settings.clone(), settings.clone());
    no_log.log = world.dir.path().join("a-folder");
    no_state.state_dir = world.dir.path().join("nothing");
    let mut taken = Some(tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port"));
    no_port.addr = taken.as_ref().and_then(|port| port.local_addr().ok()).expect("its address");
    let cases = [
        (Wanted::No, "none", ""),
        (Wanted::Broken("AI_ENV_RELAY_MESSENGER_LOG: it must be an absolute path".into()), "off", "MESSENGER_LOG"),
        (Wanted::Yes(no_log), "off", "its log cannot be opened"),
        (Wanted::Yes(no_state), "off", "held back"),
        (Wanted::Yes(no_port), "off", "its port cannot be bound"),
        (Wanted::Yes(settings), "on", ""),
    ];
    for (wanted, word, why) in cases {
        let calls = world.cloud.calls().len();
        world.start_with(wanted).await;
        world.until(word, |w| w.status().messenger == word && w.status().messenger_why.contains(why)).await;
        world.pass(20).await;
        let status = world.status();
        assert!(status.messenger == word && status.messenger_why.contains(why) && (word == "off") != status.messenger_why.is_empty(), "{status:?}");
        assert_eq!(TcpStream::connect(world.addr).await.is_ok(), word == "on", "{why}");
        if word == "none" || why.contains("LOG") || why.contains("log") {
            assert_eq!((world.cloud.calls().len(), status.messenger_keys_until), (calls, 0), "nothing of it runs");
        }
        let _worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
        let session = world.rig().token("g-all");
        answered(call(&mut world.rig().client().await, &session, "example.alpha", "get", b"{}").await).await;
        if why.contains("port") {
            assert_eq!(world.state("running"), None);
            taken.take();
            world.pass(12).await;
            world.open().await;
        }
        world.stop().await;
    }
}

/// What the status line says while it works.
#[tokio::test(start_paused = true)]
async fn the_status_counts_what_happens() {
    let world = World::new().await;
    let (a, b) = (world.agent("vm-1", &["vm-2"]), world.agent("vm-2", &["vm-1"]));
    let status = world.status();
    assert_eq!((status.messenger, status.messenger_why.as_str(), status.messenger_listeners, status.messenger_lost), ("on", "", 0, 0));
    assert!(status.messenger_keys_until > world.now() + 3_000 && status.messenger_keys_until < world.now() + 3_600, "{status:?}");
    let _ears = b.listen().await;
    a.send(&new(&["vm-2"], "x")).await.expect("stored");
    world.until("the queue is empty", |w| w.status().messenger_waiting == 0).await;
    let status = world.status();
    assert_eq!((status.messenger_listeners, status.messenger_log_dropped), (1, 0));
    assert!(status.messenger_bucket_good.abs_diff(world.now()) <= 2 && status.messenger_table_good.abs_diff(world.now()) <= 2, "{status:?}");
    world.cloud.trouble(Service::S3, "PUT", Trouble::HangUp, 1_000);
    b.report(1, State::Handed).await.expect_err("S3 is away");
    world.switch(false);
    world.until("what the owner did waits", |w| w.status().messenger_waiting > 0).await;
    world.cloud.trouble_ends();
}

/// The data sources do not feel the messenger: the relay's two threads answer a call as fast while eight agents send the
/// largest texts, two of them with files that are searched, and ten listen, and while S3 hangs with all of this waiting.
#[test]
fn a_call_to_a_data_source_keeps_its_time_whatever_the_messenger_does() {
    let relay = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("a runtime");
    let tests = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("a runtime");
    tests.block_on(async {
        let mut world = World::on_real_time().await;
        world.follow_real_time();
        world.switch(true);
        world.apart = Some(relay.handle().clone());
        world.start().await;
        world.open().await;
        let _worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
        let session = world.rig().token("g-all");
        let mut client = world.rig().client().await;
        let mut calls = async |what: &str| {
            let mut took = Vec::new();
            for _ in 0..150 {
                let began = Instant::now();
                answered(call(&mut client, &session, "example.alpha", "get", b"{}").await).await;
                took.push(began.elapsed());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            took.sort();
            println!("{what}: half of the calls within {:?}, 95 of 100 within {:?}, all within {:?}", took[75], took[142], took[149]);
            took[142]
        };
        let quiet = calls("quiet").await;

        let names: Vec<String> = (0..10).map(|n| format!("ear-{n}")).collect();
        let to: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut work = tokio::task::JoinSet::new();
        for name in &names {
            let agent = world.agent(name, &["x"]);
            let mut ears = agent.listen().await;
            work.spawn(async move {
                // It takes each message, so that its inbox has room for the next.
                while let Some(Event::Message(message)) = ears.event().await {
                    while !matches!(agent.try_post(&format!("/v1/messages/{}/state", message.number), &json!({"state": "confirmed"})).await, Ok(answer) if answer.status == 200) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            });
        }
        let text = "\"".repeat(TEXT_MAX);
        // All have their connections before the first one sends.
        let mut loud = Vec::new();
        for n in 0..8 {
            let sender = world.agent_of(ai_env_messenger::token::Claims { per_hour: 3_600, ..claims(&format!("loud-{n}"), &to, world.now()) });
            sender.present().await.expect("a good token");
            loud.push(sender);
        }
        for (n, sender) in loud.into_iter().enumerate() {
            let (to, text) = (names[n % 2..n % 2 + 5].to_vec(), text.clone());
            work.spawn(async move {
                let file = vec![b'a'; 3_000_000];
                loop {
                    let to: Vec<&str> = to.iter().map(String::as_str).collect();
                    let files = if n < 2 { vec![sender.upload("a.txt", &file).await] } else { vec![] };
                    let _ = sender.try_post("/v1/messages", &NewMessage { files, ..new(&to, &text) }).await;
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        // On a quiet computer the calls take a few milliseconds each; one text that is searched on the relay's own threads
        // would hold them for longer than this. A busy computer can spoil one round, such a text would spoil each.
        let most = quiet + Duration::from_millis(100);
        let mut loaded = calls("under load").await;
        for _ in 0..2 {
            if loaded >= most {
                loaded = calls("under load, once more").await;
            }
        }
        let sent = world.received("ear-1").len();
        println!("{sent} messages for ear-1");
        assert!(sent > 10, "there was a load: {sent}");
        world.cloud.trouble(Service::S3, "", Trouble::Late(Duration::from_secs(3_600)), 100_000);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let hanging = calls("S3 hangs").await;
        assert!(loaded < most && hanging < most, "{quiet:?} {loaded:?} {hanging:?}");
        work.shutdown().await;
        world.stop().await;
    });
}

/// What waited for seven days ends by the hourly sweep, with nobody there who asks.
#[tokio::test(start_paused = true)]
async fn the_hourly_sweep_ends_what_nobody_took() {
    let world = World::new().await;
    let a = world.agent("vm-1", &["vm-2"]);
    let number = a.send(&new(&["vm-2"], "x")).await.expect("stored").number;
    world.pass(70).await;
    // The first came within a minute after the start; from there on it is one an hour.
    world.leap(WAIT_S);
    world.pass(3_000).await;
    assert_eq!(world.received("vm-2"), [(1, "stored".to_string())]);
    world.pass(700).await;
    world.until("it has expired", |w| w.received("vm-2") == [(1, "expired".to_string())]).await;
    assert_eq!(world.agent("vm-1", &["vm-2"]).status(number).await.expect("a status").receivers[0].state, State::Expired);
}
