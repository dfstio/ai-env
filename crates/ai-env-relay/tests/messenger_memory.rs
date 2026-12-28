//! How much memory the messenger takes at most: 48 connections, 40 listeners, the largest texts, the most receivers and a
//! slow S3, against the stand-ins. The relay runs in a runtime of its own, and the allocator counts what the threads of that
//! runtime ask for; the clients and the stand-ins are not in the count, nor is what TLS takes inside its C library.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ai_env_messenger::limits::{BODY_MAX, RECEIVERS_MAX, TEXT_MAX};
use ai_env_messenger::token::Claims;
use ai_env_messenger::wire::Event;
use ai_env_relay::messenger::hub::LISTENERS_MAX;
use ai_env_relay::messenger::log::FILE_MAX;
use ai_env_relay::messenger::settings::{Settings, Wanted};
use ai_env_relay::messenger::{aws, face, service, MEMORY_MAX, REQUESTS_ROOM};
use common::aws::{Service, Trouble};
use common::post::{at_once, claims, new, Agent, World};
use serde_json::json;

/// All that the port takes.
const CONNS: usize = face::CONNS as usize;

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

/// An agent that may send as much as anybody. Every other one comes from the second address.
fn agent(world: &World, n: usize, name: &str, to: &[&str]) -> Agent {
    let mut agent = world.agent_of(Claims { per_hour: 3_600, ..claims(name, to, world.now()) });
    if n % 2 == 1 {
        agent.addr.set_ip("::1".parse().expect("an address"));
    }
    agent
}

fn names(of: std::ops::Range<usize>, prefix: &str) -> Vec<String> {
    of.map(|n| format!("{prefix}-{n}")).collect()
}

fn refs(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

/// All of them send this at once; how many of them were stored.
async fn all_send(senders: &[(Arc<Agent>, Vec<String>)], text: &str) -> usize {
    let sending = senders.iter().map(|(agent, to)| (Arc::clone(agent), new(&refs(to), text)));
    let sent = at_once(sending.map(|(agent, new)| async move { agent.send(&new).await.is_ok() })).await;
    sent.into_iter().filter(|good| *good).count()
}

#[test]
#[ignore = "takes 40 s: cargo test -p ai-env-relay --test messenger_memory -- --ignored --nocapture"]
fn the_messenger_keeps_within_its_share_of_memory() {
    let relay = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().on_thread_start(|| COUNTED.set(true)).build().expect("a runtime");
    let tests = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("a runtime");
    tests.block_on(async {
        let mut world = World::on_real_time().await;
        world.follow_real_time();
        world.switch(true);
        world.apart = Some(relay.handle().clone());
        let addr = std::net::SocketAddr::new("::".parse().expect("an address"), world.addr.port());
        world.start_with(Wanted::Yes(Settings { addr, ..world.settings() })).await;
        world.open().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let base = NOW.load(Ordering::Relaxed);
        println!("before: {} KiB", base / 1_024);
        // JSON writes every one of these in two bytes.
        let largest = "\"".repeat(TEXT_MAX);

        // 48 connections. The first 40 write to 20 names each that nobody uses, the others to 20 of the first 40.
        let all = (0..CONNS).map(|n| {
            let to = if n < LISTENERS_MAX { names(0..RECEIVERS_MAX, &format!("to-{n}")) } else { names(n - LISTENERS_MAX..n - LISTENERS_MAX + RECEIVERS_MAX, "all") };
            (Arc::new(agent(&world, n, &format!("all-{n}"), &refs(&to))), to)
        });
        let all: Vec<_> = all.collect();
        for (n, (sender, _)) in all.iter().enumerate() {
            // An address may open 20 at once, then one a second.
            if n >= 40 && n % 2 == 0 {
                tokio::time::sleep(Duration::from_millis(1_050)).await;
            }
            sender.present().await.expect("a connection");
            if n == 43 {
                // An idle connection ends after 5 s.
                at_once(all[..n].iter().map(|(agent, _)| Arc::clone(agent)).map(|agent| async move { agent.present().await })).await;
            }
        }
        assert_eq!(world.cloud.items("NAMES").len(), CONNS);
        let quiet = most("48 connections", base);
        world.cloud.trouble(Service::S3, "/message.json", Trouble::Late(Duration::from_millis(1_500)), 4);
        println!("{} of 48 stored", all_send(&all, &largest).await);
        let texts = most("48 senders of the largest text to 20 each, S3 slow", base);
        // A body that is nothing but empty texts would take many times its place, if they were kept.
        let list = vec![""; BODY_MAX / 3 - 100];
        let body = json!({"id": uuid::Uuid::now_v7().to_string(), "to": list, "kind": "text", "text": "x"});
        for _ in 0..3 {
            let sending = all[..6].iter().map(|(agent, _)| (Arc::clone(agent), body.clone()));
            let answers = at_once(sending.map(|(agent, body)| async move { agent.post("/v1/messages", &body).await.status })).await;
            assert_eq!(answers, [422; 6]);
        }
        let lists = most("6 senders of the longest list", base);
        assert!(lists <= quiet + REQUESTS_ROOM, "{lists}");
        world.cloud.trouble(Service::Table, "TransactWriteItems", Trouble::Late(Duration::from_millis(1_500)), 4);
        println!("{} of 48 stored", all_send(&all, "x").await);
        let small = most("48 senders of a small text to 20 each, the table slow", base);

        // Everybody asks what waits, behind 100 entries of what he sent to 20 each.
        for (agent, _) in &all {
            let key = format!("BOX#{}", agent.name);
            let entries = world.cloud.items(&key);
            let sent = &entries.iter().find(|(_, entry)| entry["dir"] == "out").expect("what it sent").1;
            for number in 100..200 {
                world.cloud.put(&key, &format!("N#{number:012}"), sent.clone());
            }
            let mut name = world.cloud.items("NAMES").into_iter().find(|(name, _)| *name == agent.name).expect("the name").1;
            name["next"] = 200.into();
            world.cloud.put("NAMES", &agent.name, name);
        }
        for _ in 0..2 {
            let answers = at_once(all.iter().map(|(agent, _)| Arc::clone(agent)).map(|agent| async move { agent.get("/v1/messages?state=waiting").await.status })).await;
            assert!(answers.iter().all(|status| *status == 200), "{answers:?}");
        }
        let pages = most("48 ask what waits", base);

        // 40 of the connections listen and take nothing, 8 send to 20 of them each.
        let listening = at_once(all[..LISTENERS_MAX].iter().map(|(agent, _)| Arc::clone(agent)).map(|agent| async move { agent.listen_there().await.expect("a place") })).await;
        let mut stored = 0;
        for _ in 0..3 {
            stored += all_send(&all[LISTENERS_MAX..], &largest).await;
        }
        println!("{stored} of 24 stored, {} listen", world.status().messenger_listeners);
        let loud = most("40 listeners that take nothing, 8 senders of the largest text to 20 each", base);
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
        println!("the peak: {} KiB; the sum that config.rs counts: {} KiB, and {} of it are the log's two files", peak / 1_024, MEMORY_MAX / 1_024, 2 * FILE_MAX / 1_024);
        assert!(peak + 2 * FILE_MAX as usize <= MEMORY_MAX);
        assert!(quiet <= face::MEMORY_MAX, "the connections alone");
        let entries = service::TABLE_SENDS * service::TABLE_SEND_MEMORY + aws::CONNS_MAX * (aws::CONN_MEMORY + aws::dynamo::ANSWER_MAX);
        assert!(small <= quiet + entries, "small texts take next to nothing of the rooms, so this is what their entries take: {small}");
        world.stop().await;
    });
}
