//! How much memory the messenger takes at most: 64 connections, 44 listeners, the largest texts, the most receivers and a
//! slow S3; and four transfers of 1 GB beside 40 listeners. Against the stand-ins. The relay runs in a runtime of its own, and
//! the allocator counts what the threads of that runtime ask for; the clients and the stand-ins are not in the count, nor is
//! what TLS takes inside its C library.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ai_env_messenger::limits::{BODY_MAX, RECEIVERS_MAX, TEXT_MAX};
use ai_env_messenger::token::Claims;
use ai_env_messenger::wire::{Event, State};
use ai_env_relay::messenger::hub::{LISTENERS_INSIDE, LISTENERS_MAX};
use ai_env_relay::messenger::log::FILE_MAX;
use ai_env_relay::messenger::places::TRANSFERS;
use ai_env_relay::messenger::settings::{Settings, Wanted};
use ai_env_relay::messenger::service::transfer;
use ai_env_relay::messenger::{aws, face, service, MEMORY_MAX, REQUESTS_ROOM, SHARE};
use common::aws::{Service, Trouble};
use common::post::{at_once, claims, new, Agent, Answer, Ears, World};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

/// All that the port takes.
const CONNS: usize = face::CONNS as usize;
/// Of these listen at most.
const LISTENERS: usize = LISTENERS_MAX + LISTENERS_INSIDE;

/// Every allocation carries whether it was counted in front of it, so that whoever frees it takes it back rightly.
struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static COUNTED: Cell<bool> = const { Cell::new(false) };
}

fn wider(layout: Layout) -> (Layout, usize) {
    let before = layout.align().max(16);
    (Layout::from_size_align(layout.size() + before, before).expect("a layout"), before)
}

// SAFETY: every call goes to the system's allocator with a layout that is wider by one aligned head, and what comes back is
// moved behind that head; `dealloc` moves it back and asks with the same layout.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let (wide, before) = wider(layout);
        // SAFETY: `wide` is a layout with a size above zero.
        let start = unsafe { System.alloc(wide) };
        if start.is_null() {
            return start;
        }
        let counted = COUNTED.try_with(Cell::get).unwrap_or(false);
        if counted {
            let now = NOW.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            MOST.fetch_max(now, Ordering::Relaxed);
        }
        // SAFETY: the head has at least 16 bytes, aligned to 16.
        unsafe {
            start.cast::<u64>().write(u64::from(counted));
            start.add(before)
        }
    }

    unsafe fn dealloc(&self, there: *mut u8, layout: Layout) {
        let (wide, before) = wider(layout);
        // SAFETY: `there` came from `alloc` with the same layout.
        unsafe {
            let start = there.sub(before);
            if start.cast::<u64>().read() == 1 {
                NOW.fetch_sub(layout.size(), Ordering::Relaxed);
            }
            System.dealloc(start, wide);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most since the last call, above `base`, in KiB.
fn most(what: &str, base: usize) -> usize {
    let now = NOW.load(Ordering::Relaxed);
    let most = MOST.swap(now, Ordering::Relaxed).saturating_sub(base);
    println!("{what}: {} KiB, and {} after it", most / 1_024, now.saturating_sub(base) / 1_024);
    most
}

/// An agent that may send as much as anybody. The last ones of the listeners and of the others are in MicroVMs.
fn agent(world: &World, n: usize, name: &str, to: &[&str]) -> Agent {
    let mut agent = world.agent_of(Claims { per_hour: 3_600, ..claims(name, to, world.now()) });
    if (LISTENERS_MAX..LISTENERS).contains(&n) || n >= CONNS - 8 {
        agent.addr.set_ip("127.0.0.1".parse().expect("an address"));
    }
    agent
}

/// The relay in a runtime of its own, whose threads are counted, with its port open for both sides.
async fn world(relay: &tokio::runtime::Runtime) -> World {
    let mut world = World::on_real_time().await;
    world.follow_real_time();
    world.switch(true);
    world.apart = Some(relay.handle().clone());
    let addr = std::net::SocketAddr::new("::".parse().expect("an address"), world.addr.port());
    world.start_with(Wanted::Yes(Settings { addr, ..world.settings() })).await;
    world.open().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    world
}

fn names(of: std::ops::Range<usize>, prefix: &str) -> Vec<String> {
    of.map(|n| format!("{prefix}-{n}")).collect()
}

fn refs(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

/// As many may come without a token at once from the MicroVMs, and more of them push each other out.
static COMING: Semaphore = Semaphore::const_new(4);

/// The relay ends an idle connection after 5 s, and a slow computer takes longer than that between two requests: then this one
/// comes anew, and shows its token before the next one comes.
async fn connected(agent: &Agent) {
    if !agent.connected() {
        let _one = COMING.acquire().await.expect("open");
        let _ = agent.try_post("/v1/present", &json!({})).await;
    }
}

/// The answer, whatever became of the connection meanwhile. Without a body it is a GET.
async fn answer(agent: Arc<Agent>, path: &'static str, body: Option<Value>) -> Answer {
    for _ in 0..50 {
        connected(&agent).await;
        let answer = match &body {
            Some(body) => agent.try_post(path, body).await,
            None => agent.try_get(path).await,
        };
        if let Ok(answer) = answer {
            return answer;
        }
    }
    panic!("{} gets no answer", agent.name);
}

/// All of these ask this at once.
async fn all_ask(asks: Vec<(&Arc<Agent>, &'static str, Option<Value>)>) -> Vec<Answer> {
    at_once(asks.iter().map(|(agent, ..)| Arc::clone(agent)).map(|agent| async move { connected(&agent).await })).await;
    at_once(asks.into_iter().map(|(agent, path, body)| answer(Arc::clone(agent), path, body))).await
}

/// All of them send this at once; how many of them were stored. The others found no place or no room.
async fn all_send(senders: &[(Arc<Agent>, Vec<String>)], text: &str) -> usize {
    let asks = senders.iter().map(|(agent, to)| (agent, "/v1/messages", Some(json!(new(&refs(to), text)))));
    let (stored, others): (Vec<_>, Vec<_>) = all_ask(asks.collect()).await.into_iter().partition(|answer| answer.status == 200);
    let mut why: Vec<String> = others.iter().map(|answer| format!("{:?}", answer.error().code)).collect();
    why.sort();
    why.dedup();
    println!("{} of {} stored, the others: {why:?}", stored.len(), senders.len());
    stored.len()
}

#[test]
#[ignore = "takes a minute or two: cargo test -p ai-env-relay --test messenger_memory -- --ignored --nocapture"]
fn the_messenger_keeps_within_its_share_of_memory() {
    let relay = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().on_thread_start(|| COUNTED.set(true)).build().expect("a runtime");
    let tests = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("a runtime");
    tests.block_on(async {
        let mut world = world(&relay).await;
        let base = NOW.load(Ordering::Relaxed);
        println!("before: {} KiB", base / 1_024);
        // JSON writes every one of these in two bytes.
        let largest = "\"".repeat(TEXT_MAX);

        // 64 connections. The first 44 write to 20 names each that nobody uses, the others to 20 of the first 44.
        let all = (0..CONNS).map(|n| {
            let to = if n < LISTENERS { names(0..RECEIVERS_MAX, &format!("to-{n}")) } else { names(n - LISTENERS..n - LISTENERS + RECEIVERS_MAX, "all") };
            (Arc::new(agent(&world, n, &format!("all-{n}"), &refs(&to))), to)
        });
        let all: Vec<_> = all.collect();
        for (n, (sender, _)) in all.iter().enumerate() {
            assert_eq!(answer(Arc::clone(sender), "/v1/present", Some(json!({}))).await.status, 200);
            if n % 16 == 15 {
                // So that none is idle for long.
                all_ask(all[..n].iter().map(|(agent, _)| (agent, "/v1/present", Some(json!({})))).collect()).await;
            }
        }
        assert_eq!(world.cloud.items("NAMES").len(), CONNS);
        let quiet = most("64 connections", base);
        world.cloud.trouble(Service::S3, "/message.json", Trouble::Late(Duration::from_millis(1_500)), 4);
        all_send(&all, &largest).await;
        let texts = most("64 senders of the largest text to 20 each, S3 slow", base);
        // A body that is nothing but empty texts would take many times its place, if they were kept.
        let list = vec![""; BODY_MAX / 3 - 100];
        let body = json!({"id": uuid::Uuid::now_v7().to_string(), "to": list, "kind": "text", "text": "x"});
        for _ in 0..3 {
            let answers = all_ask(all[..6].iter().map(|(agent, _)| (agent, "/v1/messages", Some(body.clone()))).collect()).await;
            assert!(answers.iter().all(|answer| answer.status == 422), "{answers:?}");
        }
        let lists = most("6 senders of the longest list", base);
        assert!(lists <= quiet + REQUESTS_ROOM, "{lists}");
        world.cloud.trouble(Service::Table, "TransactWriteItems", Trouble::Late(Duration::from_millis(1_500)), 4);
        all_send(&all, "x").await;
        let small = most("64 senders of a small text to 20 each, the table slow", base);
        // Whom a slow computer sent away comes again: each has to have sent something for what follows.
        let sent = |agent: &Agent| world.cloud.items(&format!("BOX#{}", agent.name)).into_iter().map(|(_, entry)| entry).find(|entry| entry["dir"] == "out");
        for _ in 0..50 {
            let left: Vec<_> = all.iter().filter(|(agent, _)| sent(agent).is_none()).cloned().collect();
            if left.is_empty() {
                break;
            }
            all_send(&left, "x").await;
        }

        // Everybody asks what waits, behind 100 entries of what he sent to 20 each.
        for (agent, _) in &all {
            let key = format!("BOX#{}", agent.name);
            let sent = sent(agent).expect("what it sent");
            for number in 100..200 {
                world.cloud.put(&key, &format!("N#{number:012}"), sent.clone());
            }
            let mut name = world.cloud.items("NAMES").into_iter().find(|(name, _)| *name == agent.name).expect("the name").1;
            name["next"] = 200.into();
            world.cloud.put("NAMES", &agent.name, name);
        }
        for _ in 0..2 {
            let answers = all_ask(all.iter().map(|(agent, _)| (agent, "/v1/messages?state=waiting", None)).collect()).await;
            assert!(answers.iter().all(|answer| answer.status == 200), "{answers:?}");
        }
        let pages = most("64 ask what waits", base);

        // 44 of the connections listen and take nothing, 20 send to 20 of them each.
        let listen = |agent: Arc<Agent>| async move {
            let _one = COMING.acquire().await.expect("open");
            agent.present().await.expect("a connection");
            agent.listen_there().await.expect("a place")
        };
        let listening = at_once(all[..LISTENERS].iter().map(|(agent, _)| listen(Arc::clone(agent)))).await;
        let mut stored = 0;
        for _ in 0..3 {
            stored += all_send(&all[LISTENERS..], &largest).await;
        }
        println!("{stored} of 60 stored, {} listen", world.status().messenger_listeners);
        let loud = most("44 listeners that take nothing, 20 senders of the largest text to 20 each", base);
        let heard = at_once(listening.into_iter().map(|mut ears| async move {
            let mut heard = 0;
            while let Ok(Some(event)) = tokio::time::timeout(Duration::from_secs(2), ears.event()).await {
                heard += u32::from(matches!(event, Event::Message(_)));
            }
            heard
        }));
        println!("{} lines heard", heard.await.iter().sum::<u32>());
        let reads = most("now they read", base);
        println!("lines that the log lost: {}", world.status().messenger_log_dropped);
        let peak = [quiet, loud, reads, texts, lists, small, pages].into_iter().max().unwrap_or(0);
        println!("the peak: {} KiB; the sum without the transfers: {} KiB, and {} of it are the log's two files", peak / 1_024, MEMORY_MAX / 1_024, 2 * FILE_MAX / 1_024);
        assert!(peak + 2 * FILE_MAX as usize <= MEMORY_MAX);
        assert!(quiet <= face::MEMORY_MAX, "the connections alone");
        let entries = service::TABLE_SENDS * service::TABLE_SEND_MEMORY + aws::CONNS_MAX * (aws::CONN_MEMORY + aws::dynamo::ANSWER_MAX);
        assert!(small <= quiet + entries, "small texts take next to nothing of the rooms, so this is what their entries take: {small}");
        world.stop().await;
    });
}

/// How long until a message to this listener is there, of `times`, the longest first. It reports each, so that its inbox does
/// not fill, and no faster than the 300 requests a minute that a name has.
async fn arrives_after(sender: &Agent, to: &Agent, ears: &mut Ears, times: usize) -> Vec<Duration> {
    let mut took = Vec::new();
    for n in 0..times {
        let (began, text) = (Instant::now(), format!("message {n}"));
        sender.send(&new(&[&to.name], &text)).await.expect("stored");
        let there = loop {
            let message = ears.message().await;
            if message.text == text {
                break message.number;
            }
        };
        took.push(began.elapsed());
        to.report(there, State::Confirmed).await.expect("reported");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    took.sort_by(|a, b| b.cmp(a));
    took
}

/// The head of a request, for a body of `len` bytes.
fn head(agent: &Agent, line: &str, len: u64) -> String {
    let length = if len > 0 { format!("content-length: {len}\r\n") } else { String::new() };
    format!("{line} HTTP/1.1\r\nhost: ai-env-relay\r\nai-env-msg: 1\r\nauthorization: Bearer {}\r\n{length}\r\n", agent.token)
}

/// Two uploads and two downloads of 1 GB at the same time, whose bytes nobody has in memory, while 40 listen and one gets a
/// message after the other. On Linux this is run with 512 MiB for the process, of which the test's own part is the larger.
/// `AI_ENV_TEST_TRANSFER_BYTES` makes the files smaller.
#[test]
#[ignore = "takes minutes: cargo test --release -p ai-env-relay --test messenger_memory -- --ignored --nocapture four_transfers"]
fn four_transfers_of_a_gigabyte_keep_within_the_share_and_hold_no_message_up() {
    let size: u64 = std::env::var("AI_ENV_TEST_TRANSFER_BYTES").map_or(1_000_000_000, |size| size.parse().expect("a number"));
    let relay = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().on_thread_start(|| COUNTED.set(true)).build().expect("a runtime");
    let tests = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("a runtime");
    tests.block_on(async {
        let mut world = world(&relay).await;
        let base = NOW.load(Ordering::Relaxed);
        let mut listening = Vec::new();
        for n in 0..LISTENERS_MAX {
            let ear = world.agent(&format!("ear-{n}"), &["lead"]);
            listening.push((ear.listen().await, ear));
        }
        let (mut ears, ear) = listening.pop().expect("a listener");
        let lead = world.agent_of(Claims { per_hour: 3_600, ..claims("lead", &[&ear.name], world.now()) });
        let quiet = arrives_after(&lead, &ear, &mut ears, 10).await;
        let without = most("40 listeners", base);

        let mut running = tokio::task::JoinSet::new();
        for k in 0..2 {
            // An upload is announced with the size of a real file; this one is put into the table as if it were one.
            let up = world.agent(&format!("up-{k}"), &["lead"]);
            up.present().await.expect("a good token");
            let upload = uuid::Uuid::now_v7().to_string();
            world.cloud.put(&format!("UPLOAD#{}", up.name), &upload, json!({"file": "a.bin", "size": size, "sha256": sum_of_zeros(size), "ttl": world.now() + 86_400}));
            running.spawn(async move {
                let mut stream = up.dial().await.expect("a connection");
                stream.write_all(head(&up, &format!("PUT /v1/files/{upload}"), size).as_bytes()).await.expect("sent");
                let (zeros, mut left) = (vec![0; 65_536], size);
                while left > 0 {
                    let piece = left.min(65_536);
                    stream.write_all(&zeros[..piece as usize]).await.expect("sent");
                    left -= piece;
                }
                stream.flush().await.expect("sent");
                let mut answer = [0; 12];
                stream.read_exact(&mut answer).await.expect("an answer");
                assert_eq!(&answer, b"HTTP/1.1 200");
            });
        }
        for k in 0..2 {
            let down = world.agent(&format!("down-{k}"), &["lead"]);
            let sender = world.agent(&format!("lead-{k}"), &[&down.name]);
            let upload = sender.upload("a.bin", &[0; 9]).await;
            sender.send(&ai_env_messenger::wire::NewMessage { files: vec![upload], ..new(&[&down.name], "see the file") }).await.expect("stored");
            // Its file grows behind everybody's back.
            let id = world.cloud.items(&format!("BOX#{}", down.name))[0].1["id"].as_str().expect("an id").to_string();
            let mut body = world.cloud.items(&format!("MSG#{id}")).remove(0).1;
            let key = body["files"][0]["key"].as_str().expect("a key").to_string();
            body["files"][0]["version"] = world.cloud.make(&key, size).into();
            body["files"][0]["size"] = size.into();
            world.cloud.put(&format!("MSG#{id}"), "BODY", body);
            running.spawn(async move {
                let mut stream = down.dial().await.expect("a connection");
                stream.write_all(head(&down, "GET /v1/messages/1/files/1", 0).as_bytes()).await.expect("sent");
                let (mut bytes, mut got, mut begun) = (vec![0; 65_536], 0, false);
                while got < size {
                    let n = stream.read(&mut bytes).await.expect("more of it");
                    assert!(n > 0, "it ended after {got} bytes");
                    let mut part = &bytes[..n];
                    if !begun {
                        assert!(part.starts_with(b"HTTP/1.1 200"));
                        let end = part.windows(4).position(|w| w == b"\r\n\r\n").expect("the head in one piece");
                        (part, begun) = (&part[end + 4..], true);
                    }
                    assert!(part.iter().all(|b| *b == 0));
                    got += part.len() as u64;
                }
            });
        }
        let began = Instant::now();
        // A busy computer can spoil one round; transfers that hold the messages up would spoil each.
        let (mut rounds, mut good) = (Vec::new(), 0);
        while !running.is_empty() {
            let round = arrives_after(&lead, &ear, &mut ears, 10).await;
            good += usize::from(round[0] < quiet[0] + Duration::from_secs(2));
            rounds.push(round[0]);
            // Each a little longer: a slow computer then stays below what the sender may send in an hour.
            tokio::time::sleep(Duration::from_millis(500 + 100 * rounds.len() as u64)).await;
            while let Some(done) = running.try_join_next() {
                done.expect("no panic");
            }
        }
        rounds.sort();
        println!("{size} bytes, four times, in {:?}; the slowest message of 10 took {:?} before, and in {} rounds beside the transfers {:?} to {:?}", began.elapsed(), quiet[0], rounds.len(), rounds[0], rounds[rounds.len() - 1]);
        let with = most("the same beside four transfers", base);
        // What the kernel holds is not in the count.
        let kernel = face::SOCKETS_MAX + TRANSFERS * aws::stream::SOCKETS;
        println!("the four took {} KiB, of {} at most; all of it {} KiB, and {} of the kernel's, of {}", with.saturating_sub(without) / 1_024, transfer::MEMORY_MAX / 1_024, with / 1_024, kernel / 1_024, SHARE / 1_024);
        assert!(good > 0, "every round had a message that took more than 2 s: {rounds:?}");
        assert!(with + kernel <= SHARE);
        assert!(with.saturating_sub(without) + TRANSFERS * aws::stream::SOCKETS <= transfer::MEMORY_MAX);
        world.stop().await;
    });
}

/// The SHA-256 of so many zero bytes.
fn sum_of_zeros(size: u64) -> String {
    let (zeros, mut hash, mut left) = ([0; 65_536], aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256), size);
    while left > 0 {
        let piece = left.min(65_536);
        hash.update(&zeros[..piece as usize]);
        left -= piece;
    }
    hex::encode(hash.finish())
}
