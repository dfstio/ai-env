//! The store against the stand-in for DynamoDB.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;

use serde_json::{json, Value as Json};

use super::super::aws::{Aws, Place};
use super::*;
use crate::serve::SystemClock;
use crate::test_aws::{until, Cloud, Service, Trouble, BUCKET, REGION, TABLE};

/// A store on the client, on the stand-in.
#[derive(Clone)]
struct Rig {
    cloud: Cloud,
    store: Store,
}

/// A client of its own, as another process has it.
fn store_on(cloud: &Cloud) -> Store {
    let dir = tempfile::tempdir().expect("a folder");
    let file = dir.path().join("aws.json");
    std::fs::write(&file, cloud.keys_file(36_000)).expect("the keys");
    let place = Place { region: REGION.into(), table: TABLE.into(), bucket: BUCKET.into(), file };
    let aws = Aws::trusting(place, Arc::new(SystemClock), cloud.roots(), cloud.port()).expect("a client");
    aws.refresh().expect("read");
    Store::new(aws.table())
}

impl Rig {
    async fn new() -> Rig {
        let cloud = Cloud::start().await;
        Rig { store: store_on(&cloud), cloud }
    }

    fn another(&self) -> Store {
        store_on(&self.cloud)
    }

    fn items(&self, pk: &str) -> Vec<(String, Json)> {
        self.cloud.items(pk)
    }

    fn put(&self, pk: &str, sk: &str, attributes: Json) {
        self.cloud.put(pk, sk, attributes);
    }

    /// All that the store asked for so far.
    fn calls(&self) -> Vec<String> {
        self.cloud.calls()
    }
}

/// The stand-in holds the test's paused clock, because a call takes real time. This lets the clock go on, 40 ms for each
/// turn that the runtime takes, so a slow machine slows it down as well.
fn time_goes_on() {
    tokio::spawn(async {
        loop {
            let _ = tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(1))).await;
            tokio::time::advance(Duration::from_millis(40)).await;
        }
    });
}

/// Runs all of them at the same time: most of each is waiting for a time limit.
async fn at_once<T: Send + 'static, F: Future<Output = T> + Send + 'static>(all: impl IntoIterator<Item = F>) -> Vec<T> {
    let mut tasks = JoinSet::new();
    for one in all {
        tasks.spawn(one);
    }
    let mut done = Vec::new();
    while let Some(one) = tasks.join_next().await {
        done.push(one.expect("no panic"));
    }
    done
}

/// 2026-12-28 05:00:00 UTC, the beginning of a clock hour.
const NOW: u64 = 1_798_434_000;

/// The attributes of one item.
fn at(rig: &Rig, pk: &str, sk: &str) -> Json {
    rig.items(pk).into_iter().find(|(k, _)| k == sk).map_or(Json::Null, |(_, item)| item)
}

fn uuid7(n: u64) -> String {
    format!("0199a1b2-0000-7000-8000-{n:012}")
}

/// Message `n` of a sender: the text and the ids follow from the number.
fn message(from: &str, to: &[&str], n: u64, at: u64) -> Sending {
    let body = Body { from: from.into(), to: to.iter().map(|t| t.to_string()).collect(), kind: Kind::Text, text: format!("text {n} of {from}"), files: vec![], at };
    Sending { id: format!("id-{from}-{n}"), client_id: uuid7(n), hash: format!("hash-{from}-{n}"), body, re: None, per_hour: 60 }
}

fn nothing_lifted() -> BTreeMap<(String, String), u64> {
    BTreeMap::new()
}

async fn sent(store: &Store, new: &Sending) -> Placed {
    store.send(new, &nothing_lifted()).await.expect("sent")
}

fn numbers_of(entries: &[Entry]) -> Vec<u64> {
    entries.iter().map(|e| e.number).collect()
}

async fn waits(store: &Store, name: &str, now: u64) -> Vec<u64> {
    numbers_of(&store.waiting(name, 0, 1_000, now).await.expect("read").entries)
}

fn open_of(rig: &Rig, from: &str, to: &str) -> u64 {
    at(rig, &format!("PAIR#{from}#{to}"), "P")["open"].as_u64().unwrap_or(0)
}

#[test]
fn words_and_lengths_are_those_of_the_wire() {
    for (word, kind) in KINDS {
        assert_eq!((json!(kind), kind_of(word), kind_word(kind)), (json!(word), kind, word));
    }
    for (word, state) in STATES {
        assert_eq!((json!(state), state_of(word), state_word(state)), (json!(word), state, word));
    }
    assert_eq!((kind_of("later"), state_of("later")), (Kind::Unknown, State::Unknown));
    let all: String = (0..0x800).filter_map(char::from_u32).chain(['\u{2028}', '\u{1f469}', '\u{ffff}']).collect();
    assert_eq!(json_len(&all), serde_json::to_string(&all).expect("json").len() as u64);
}

#[test]
fn what_the_owner_mistyped_opens_nothing() {
    let entry = |sk: &str, values: &[(&str, Value)]| {
        let mut item: Item = values.iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
        item.insert("sk".into(), s(sk));
        item
    };
    let n = Value::N;
    assert_eq!(Control::of(&[]), Control::default());
    assert!(!Control::default().on, "a switch that was never set");
    let on = Control::of(&[entry("SWITCH", &[("on", Value::Bool(true)), ("at", n(5))])]);
    assert_eq!((on.on, on.at), (true, 5));
    for bad in [vec![("on", s("true")), ("at", n(5))], vec![("on", n(1)), ("at", n(5))], vec![("at", n(5))], vec![("on", Value::Bool(true))], vec![("on", Value::Bool(true)), ("at", s("5"))]] {
        assert!(!Control::of(&[entry("SWITCH", &bad)]).on, "{bad:?}");
    }

    let names = Control::of(&[
        entry("NAME#lead", &[("at", n(10)), ("released", n(20))]),
        entry("NAME#vm-1", &[("at", n(10)), ("released", n(0))]),
        entry("NAME#vm-2", &[("at", n(10))]),
        entry("NAME#vm-3", &[("at", s("10")), ("released", n(20))]),
        entry("NAME#vm-4", &[("at", n(10)), ("released", s("20"))]),
        entry("NAME#vm-5", &[("at", n(u64::MAX)), ("released", n(20))]),
        entry("NAME#vm-6", &[]),
        entry("LATER#vm-7", &[("at", n(10))]),
    ]);
    assert!(!names.blocks("lead") && names.refuses("lead", 10) && !names.refuses("lead", 11), "released: the old tokens stay refused");
    for blocked in ["vm-1", "vm-2", "vm-3", "vm-4", "vm-5", "vm-6"] {
        assert!(names.blocks(blocked) && names.refuses(blocked, u64::MAX), "{blocked}");
    }
    assert!(!names.blocks("vm-7") && !names.refuses("vm-7", 1), "nobody said anything about it");

    let pauses = Control::of(&[
        entry("PAUSE#lead#vm-1", &[("lifted", n(7)), ("ttl", n(9))]),
        entry("PAUSE#lead#vm-2", &[("lifted", s("7"))]),
        entry("PAUSE#lead", &[("lifted", n(7))]),
        entry("PAUSE#", &[]),
    ]);
    assert_eq!(pauses.lifted, BTreeMap::from([(("lead".to_string(), "vm-1".to_string()), 7)]));
}

#[test]
fn one_more_message_in_a_direction() {
    let was = Pair { hour: NOW / HOUR_S, count: 59, paused: 0, by: String::new(), open: 3, since: NOW - 9, ttl: NOW + 9, was: None };
    let goes = |pair: &Pair, at, lifted| match pair.one_more(at, 60, lifted) {
        Turn::Goes(new) => Some((new.hour * HOUR_S, new.count, new.paused, new.open, new.ttl)),
        _ => None,
    };
    assert_eq!(goes(&was, NOW + 5, None), Some((NOW, 60, 0, 4, NOW + 5 + KEEP_S)));
    let full = Pair { count: 60, ..was.clone() };
    assert_eq!(full.one_more(NOW + 5, 60, None), Turn::Begins(Pair { paused: NOW + 5, ..full.clone() }), "61 in one clock hour");
    assert_eq!(goes(&full, NOW + HOUR_S, None), Some((NOW + HOUR_S, 1, 0, 4, NOW + HOUR_S + KEEP_S)), "the next clock hour");
    assert_eq!(goes(&full, NOW + 5, Some(NOW + 5)), None, "a lift without a pause lifts nothing");

    let began = NOW + 100;
    let rests = Pair { paused: began, ..full.clone() };
    for lifted in [None, Some(began), Some(began - 1), Some(NOW + 200 + CLOCK_SKEW_S + 1), Some(1 << 59)] {
        assert_eq!(rests.one_more(NOW + 200, 60, lifted), Turn::Rests(began + PAUSE_S), "{lifted:?}");
    }
    assert_eq!(rests.one_more(began + PAUSE_S - 1, 60, None), Turn::Rests(began + PAUSE_S));
    assert_eq!(goes(&rests, began + PAUSE_S, None), Some((NOW + HOUR_S, 1, 0, 4, began + PAUSE_S + KEEP_S)), "it ended by itself");
    assert_eq!(goes(&rests, NOW + 200, Some(began + 1)), Some((NOW, 1, 0, 4, NOW + 200 + KEEP_S)), "lifted in the same hour: the count begins at 1");

    let many = Pair { open: 50, ..was.clone() };
    assert_eq!(many.one_more(NOW, 60, None), Turn::Full);
    assert_eq!(Pair { open: 49, ..was }.one_more(NOW, 60, None), Turn::Goes(Pair { count: 60, open: 50, ttl: NOW + KEEP_S, ..many }));
}

/// The table is read by the owner's programs too, so its attributes are a contract.
#[tokio::test(start_paused = true)]
async fn a_message_is_in_the_table_in_the_agreed_form() {
    let rig = Rig::new().await;
    let store = &rig.store;
    sent(store, &message("vm-1", &["vm-2"], 1, NOW - 10)).await;
    let mut new = message("lead", &["vm-1", "vm-2"], 7, NOW);
    new.body.files = vec![Kept { name: "a.md".into(), size: 5, sha256: "0a".repeat(32), key: "record/x/file-1".into(), version: "v1".into() }];
    new.body.text = "a\n\"b\"".into();
    let placed = sent(store, &new).await;
    let to = vec![("vm-1".to_string(), 2), ("vm-2".to_string(), 2)];
    assert_eq!(placed, Placed { id: "id-lead-7".into(), number: 1, at: NOW, to: to.clone() });

    let names = [("vm-1", 2), ("vm-2", 2)].map(|(name, n)| json!({ "name": name, "n": n }));
    let common = json!({ "id": "id-lead-7", "from": "lead", "kind": "text", "size": 5, "json": 10, "files": 1, "at": NOW, "ttl": NOW + 30 * DAY_S });
    let with = |more: Json| {
        let mut item = common.clone();
        item.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
        item
    };
    assert_eq!(rig.items("BOX#lead"), vec![("N#000000000001".into(), with(json!({ "dir": "out", "to": names })))]);
    assert_eq!(at(&rig, "BOX#vm-2", "N#000000000002"), with(json!({ "dir": "in", "n": 1, "state": "stored", "since": NOW, "handed": false })));
    assert_eq!(rig.items("SEND#lead"), vec![(uuid7(7), json!({ "id": "id-lead-7", "n": 1, "to": names, "hash": "hash-lead-7", "at": NOW, "ttl": NOW + 8 * DAY_S }))]);
    let file = json!({ "name": "a.md", "size": 5, "sha256": "0a".repeat(32), "key": "record/x/file-1", "version": "v1" });
    let body = json!({ "from": "lead", "to": ["vm-1", "vm-2"], "kind": "text", "text": "a\n\"b\"", "files": [file], "at": NOW, "ttl": NOW + 30 * DAY_S });
    assert_eq!(rig.items("MSG#id-lead-7"), vec![("BODY".into(), body)]);
    assert_eq!(rig.items("PAIR#lead#vm-1"), vec![("P".into(), json!({ "hour": NOW / 3_600, "count": 1, "paused": 0, "by": "", "open": 1, "since": NOW, "ttl": NOW + 30 * DAY_S }))]);
    assert_eq!(at(&rig, "NAMES", "vm-2"), json!({ "next": 3, "start": 1, "low": 1, "iat": 0, "jti": "", "exp": 0, "fresh": "", "ttl": NOW + 37 * DAY_S }));

    // And back.
    let own = store.entry("lead", 1, NOW).await.expect("read").expect("there");
    assert_eq!((own.side, &own.to, own.files, own.json, own.state), (Side::Out, &to, 1, 10, State::Stored));
    let theirs = store.entry("vm-2", 2, NOW).await.expect("read").expect("there");
    assert_eq!((theirs.side, theirs.to.len(), theirs.from.as_str(), theirs.state, theirs.since, theirs.handed), (Side::In, 0, "lead", State::Stored, NOW, false));
    assert_eq!(store.body(&theirs.id, NOW).await, Ok(Some(new.body.clone())));
    assert_eq!(store.receivers(&own, NOW).await, Ok(vec![("vm-1".into(), State::Stored, NOW), ("vm-2".into(), State::Stored, NOW)]));
    assert_eq!(store.entry("vm-2", 3, NOW).await, Ok(None));
    assert_eq!(store.entry("nobody", 1, NOW).await, Ok(None));
    assert_eq!(store.body("id-lead-8", NOW).await, Ok(None));
    assert_eq!(waits(store, "vm-2", NOW).await, [1, 2]);
    assert_eq!(waits(store, "lead", NOW).await, [0; 0], "what it sent waits for others");
}

#[tokio::test(start_paused = true)]
async fn a_client_id_gives_its_first_answer_again() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let new = message("lead", &["vm-1"], 1, NOW);
    assert_eq!(store.before("lead", &new.client_id, &new.hash).await, Ok(Before::Nothing));
    let placed = sent(store, &new).await;
    // Another process, later, and the direction rests by now.
    let (again, store) = (Sending { per_hour: 1, body: Body { at: NOW + 9, ..new.body.clone() }, ..new.clone() }, rig.another());
    assert_eq!(store.before("lead", &new.client_id, &new.hash).await, Ok(Before::Same(placed.clone())));
    assert_eq!(store.send(&again, &nothing_lifted()).await, Err(NotSent::Before(Before::Same(placed))));
    let other = Sending { hash: "another".into(), ..new };
    assert_eq!(store.before("lead", &other.client_id, &other.hash).await, Ok(Before::Other));
    assert_eq!(store.send(&other, &nothing_lifted()).await, Err(NotSent::Before(Before::Other)));
    assert_eq!(rig.items("BOX#vm-1").len(), 1);
    assert_eq!(at(&rig, "MSG#id-lead-1", "BODY")["at"], NOW, "the first one's body is not touched");
    // Another name's client ids are its own.
    assert_eq!(store.before("vm-1", &uuid7(1), "hash-lead-1").await, Ok(Before::Nothing));
}

/// DynamoDB deletes the item of a name that rested for 37 days, and it may hold an entry of that name still.
#[tokio::test(start_paused = true)]
async fn numbers_never_come_twice() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let entry = json!({ "dir": "in", "id": "old", "from": "lead", "n": 3, "kind": "text", "size": 1, "json": 3, "files": 0, "state": "stored", "since": 5, "at": 5, "handed": false, "ttl": 6 });
    rig.put("BOX#vm-1", "N#000000000007", entry);
    assert_eq!(sent(store, &message("lead", &["vm-1"], 1, NOW)).await.to, [("vm-1".to_string(), 8)]);
    let name = store.name("vm-1").await.expect("read").expect("there");
    assert_eq!((name.next, name.start), (9, 8), "and what was there before belongs to nobody now");
    assert_eq!(store.entry("vm-1", 7, 10).await, Ok(None));
    // The same for a name whose token is shown first, and one that begins anew.
    rig.put("BOX#vm-2", "N#000000000041", json!({}));
    assert!(matches!(store.newest("vm-2", 9, "j", 10, NOW).await, Ok(Newest::Yes(n)) if (n.next, n.start) == (42, 42)));
    assert_eq!(store.begin_anew("vm-3", "a", NOW).await.map(|n| (n.next, n.start)), Ok((1, 1)));
    // A key that is no number is no reason to begin at 1.
    rig.put("BOX#vm-4", "N#00000000004x", json!({}));
    assert_eq!(store.send(&message("lead", &["vm-4"], 2, NOW), &nothing_lifted()).await, Err(NotSent::Fault(Fault::Malformed)));
}

#[tokio::test(start_paused = true)]
async fn too_many_messages_an_hour_pause_the_direction_once() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let new = |n, at| Sending { per_hour: 3, ..message("lead", &["vm-1"], n, at) };
    for n in 1..=3 {
        sent(store, &new(n, NOW + n)).await;
        report(store, "vm-1", n, State::Confirmed, NOW + n).await;
    }
    let until = NOW + 4 + PAUSE_S;
    let paused = |began| NotSent::Paused { name: "vm-1".into(), until, began };
    let to = ["vm-1".to_string()];
    let none = nothing_lifted();
    assert_eq!(store.may_send("id-lead-4", "lead", &to, 4, &none, NOW + 4).await, Ok(()), "with another token's limit");
    assert_eq!(store.may_send("id-lead-4", "lead", &to, 3, &none, NOW + 4).await, Err(paused(true)), "it begins before anything is written");
    assert_eq!(store.may_send("id-lead-4", "lead", &to, 3, &none, NOW + 4).await, Err(paused(false)), "told once");
    assert_eq!(store.send(&new(4, NOW + 4), &nothing_lifted()).await, Err(paused(false)));
    assert_eq!(store.before("lead", &uuid7(4), "hash-lead-4").await, Ok(Before::Nothing));
    assert_eq!((rig.items("BOX#vm-1").len(), rig.items("MSG#id-lead-4").len()), (3, 0), "nothing of it is there");
    // The other way is open, and so is the way to another.
    sent(store, &message("vm-1", &["lead"], 1, NOW + 5)).await;
    assert_eq!(store.send(&Sending { body: Body { to: vec!["vm-2".into(), "vm-1".into()], ..new(5, NOW + 5).body }, ..new(5, NOW + 5) }, &nothing_lifted()).await, Err(paused(false)), "all or none");
    assert_eq!(rig.items("BOX#vm-2"), []);
    sent(store, &message("lead", &["vm-2"], 6, NOW + 5)).await;

    // The owner lifts it; the count begins at 1, and the next pause is a new one.
    let lifted = |at| BTreeMap::from([(("lead".to_string(), "vm-1".to_string()), at)]);
    assert_eq!(store.send(&new(7, NOW + 9), &lifted(NOW + 4)).await, Err(paused(false)), "not later than its start");
    assert!(store.may_send("id-lead-7", "lead", &to, 3, &lifted(NOW + 8), NOW + 9).await.is_ok());
    for n in 7..=9 {
        assert!(store.send(&new(n, NOW + 9), &lifted(NOW + 8)).await.is_ok(), "{n}");
    }
    let again = Err(NotSent::Paused { name: "vm-1".into(), until: NOW + 10 + PAUSE_S, began: true });
    assert_eq!(store.send(&new(10, NOW + 10), &lifted(NOW + 8)).await, again);
    // And it ends by itself, in that second.
    let end = NOW + 10 + PAUSE_S;
    assert!(store.send(&new(10, end - 1), &nothing_lifted()).await.is_err());
    sent(store, &new(10, end)).await;
    assert_eq!(at(&rig, "PAIR#lead#vm-1", "P")["count"], 1);
}

#[tokio::test(start_paused = true)]
async fn fifty_messages_wait_and_no_more() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let new = |n| Sending { per_hour: 1_000, ..message("lead", &["vm-1"], n, NOW) };
    for n in 1..=50 {
        sent(store, &new(n)).await;
    }
    let full = NotSent::InboxFull { name: "vm-1".into() };
    assert_eq!(store.send(&new(51), &nothing_lifted()).await, Err(full.clone()));
    assert_eq!(store.may_send("id-lead-51", "lead", &["vm-1".into()], 1_000, &nothing_lifted(), NOW).await, Err(full.clone()));
    let both = Sending { body: Body { to: vec!["vm-2".into(), "vm-1".into()], ..new(51).body }, ..new(51) };
    assert_eq!(store.send(&both, &nothing_lifted()).await, Err(full.clone()));
    assert_eq!((rig.items("BOX#vm-2"), rig.items("MSG#id-lead-51")), (vec![], vec![]), "all or none");
    sent(store, &message("vm-2", &["vm-1"], 1, NOW)).await;
    // Handed over is not at its end; confirmed is.
    report(store, "vm-1", 9, State::Handed, NOW).await;
    assert_eq!(store.send(&new(51), &nothing_lifted()).await, Err(full.clone()));
    report(store, "vm-1", 9, State::Failed, NOW).await;
    assert_eq!(open_of(&rig, "lead", "vm-1"), 49);
    sent(store, &new(51)).await;
    assert_eq!(store.send(&new(52), &nothing_lifted()).await, Err(full.clone()));
    // In one page and in many.
    rig.cloud.trouble(Service::Table, "Query", Trouble::ShortPage(7), 9);
    let all: Vec<u64> = (1..=52).filter(|n| *n != 9).collect();
    assert_eq!(waits(store, "vm-1", NOW).await, all);
    let first = store.waiting("vm-1", 0, 50, NOW).await.expect("read");
    assert_eq!((numbers_of(&first.entries), first.more, first.gap), (all[..50].to_vec(), true, None));
    let rest = store.waiting("vm-1", first.entries[49].number, 50, NOW).await.expect("read");
    assert_eq!((numbers_of(&rest.entries), rest.more, rest.gap), (all[50..].to_vec(), false, None));
    assert_eq!(store.waiting("vm-1", u64::MAX, 50, NOW).await, Ok(Page::default()));
    assert_eq!(store.waiting("vm-1", 0, 51, NOW).await.map(|page| (page.entries.len(), page.more)), Ok((51, false)), "as many as there are");
}

/// The messenger was off for a week: no sweep, no report.
#[tokio::test(start_paused = true)]
async fn an_inbox_is_empty_a_week_after_the_last_message() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let new = |n, at| Sending { per_hour: 1_000, ..message("lead", &["vm-1"], n, at) };
    for n in 1..=50 {
        sent(store, &new(n, NOW + n / 50)).await;
    }
    let end = NOW + 1 + WAIT_S;
    assert_eq!(store.send(&new(51, end - 1), &nothing_lifted()).await, Err(NotSent::InboxFull { name: "vm-1".into() }));
    sent(store, &new(51, end)).await;
    sent(store, &new(52, end - 2)).await; // it came first and took longer
    check(&rig, &["lead", "vm-1"]);
    assert_eq!(open_of(&rig, "lead", "vm-1"), 2);
    assert_eq!(store.expire("vm-1", 99, end + 1).await.map(|e| e.len()), Ok(50));
    assert_eq!(open_of(&rig, "lead", "vm-1"), 2, "the sweep takes nothing off that is not counted any more");
    for number in [51, 52] {
        report(store, "vm-1", number, State::Confirmed, end + 2).await;
    }
    assert_eq!(open_of(&rig, "lead", "vm-1"), 0);
}

async fn report(store: &Store, name: &str, number: u64, state: State, now: u64) -> bool {
    let (entry, changed) = store.report(name, number, state, now).await.expect("reported");
    assert_eq!((entry.number, entry.state), (number, state));
    changed
}

#[tokio::test(start_paused = true)]
async fn a_reference_has_the_receivers_number() {
    let rig = Rig::new().await;
    let store = &rig.store;
    // So that the numbers of the two differ.
    sent(store, &message("vm-2", &["lead"], 1, NOW)).await;
    sent(store, &message("vm-2", &["lead", "vm-1"], 2, NOW)).await;
    sent(store, &message("lead", &["vm-1"], 1, NOW)).await; // lead 3, vm-1 2
    let re = |from: &str, to: &[&str], n, re| Sending { re: Some(re), ..message(from, to, n, NOW + 1) };
    // An answer, and an answer to the answer.
    let answer = sent(store, &re("vm-1", &["lead"], 1, 2)).await;
    assert_eq!((answer.number, answer.to[0].1), (3, 4));
    let refs = |entry: Option<Entry>| entry.expect("there").re;
    assert_eq!(refs(store.entry("vm-1", 3, NOW).await.expect("read")), Some(2));
    assert_eq!(refs(store.entry("lead", 4, NOW).await.expect("read")), Some(3), "lead's own number of what it wrote");
    sent(store, &re("lead", &["vm-1"], 2, 4)).await;
    assert_eq!(refs(store.entry("vm-1", 4, NOW).await.expect("read")), Some(3));
    // One of its own messages to the same receiver, one of several.
    sent(store, &re("vm-2", &["vm-1"], 3, 2)).await;
    assert_eq!(refs(store.entry("vm-1", 5, NOW).await.expect("read")), Some(1));

    // Not between these two, no such number, two receivers, 30 days old.
    let none = Err(NotSent::NoSuchMessage);
    for bad in [re("lead", &["vm-1"], 9, 1), re("lead", &["vm-1"], 9, 99), re("lead", &["vm-2"], 9, 3), re("lead", &["vm-1", "vm-2"], 9, 3)] {
        assert_eq!(store.send(&bad, &nothing_lifted()).await, none, "{:?} to {:?}", bad.re, bad.body.to);
    }
    let late = |at| Sending { body: Body { at, ..message("lead", &["vm-1"], 9, NOW).body }, ..re("lead", &["vm-1"], 9, 3) };
    assert_eq!(store.send(&late(NOW + KEEP_S), &nothing_lifted()).await, none);
    sent(store, &late(NOW + KEEP_S - 1)).await;

    // The receiver began anew: the message goes, and names nothing that this one never had.
    store.begin_anew("vm-1", "a", NOW).await.expect("begun");
    let placed = sent(store, &re("lead", &["vm-1"], 10, 3)).await;
    assert_eq!(refs(store.entry("vm-1", placed.to[0].1, NOW).await.expect("read")), None);
    // The sender began anew: it has no such message.
    store.begin_anew("lead", "a", NOW).await.expect("begun");
    assert_eq!(store.send(&re("lead", &["vm-1"], 11, 3), &nothing_lifted()).await, none);
}

#[tokio::test(start_paused = true)]
async fn a_state_is_reported_and_ends_once() {
    let rig = Rig::new().await;
    let store = &rig.store;
    sent(store, &message("lead", &["vm-1"], 1, NOW)).await;
    let no = |state| Err(NotReported::BadState(state));
    assert_eq!(store.report("vm-1", 1, State::WaitingOwner, NOW + 1).await, no(State::Stored));
    assert!(report(store, "vm-1", 1, State::Handed, NOW + 1).await);
    assert!(!report(store, "vm-1", 1, State::Handed, NOW + 2).await, "the same again");
    let entry = store.entry("vm-1", 1, NOW + 2).await.expect("read").expect("there");
    assert_eq!((entry.state, entry.since, entry.handed), (State::Handed, NOW + 1, true));
    assert!(report(store, "vm-1", 1, State::WaitingOwner, NOW + 3).await);
    assert!(report(store, "vm-1", 1, State::Handed, NOW + 4).await);
    assert_eq!((open_of(&rig, "lead", "vm-1"), waits(store, "vm-1", NOW + 4).await), (1, vec![1]));
    assert!(report(store, "vm-1", 1, State::Confirmed, NOW + 5).await);
    assert!(!report(store, "vm-1", 1, State::Confirmed, NOW + 6).await);
    assert_eq!((open_of(&rig, "lead", "vm-1"), waits(store, "vm-1", NOW + 6).await), (0, vec![]), "taken off once");
    for state in [State::Handed, State::WaitingOwner, State::Failed] {
        assert_eq!(store.report("vm-1", 1, state, NOW + 7).await, no(State::Confirmed));
    }
    for state in [State::Stored, State::Expired, State::Unknown] {
        assert_eq!(store.report("vm-1", 1, state, NOW + 7).await, no(State::Confirmed), "{state:?} is nobody's to report");
    }
    let own = store.entry("lead", 1, NOW).await.expect("read").expect("there");
    assert_eq!(store.receivers(&own, NOW + 9).await, Ok(vec![("vm-1".into(), State::Confirmed, NOW + 5)]));
    // Only its receiver, and only a number that there is.
    for (name, number) in [("lead", 1), ("vm-1", 0), ("vm-1", 2), ("vm-1", u64::MAX), ("vm-2", 1)] {
        assert_eq!(store.report(name, number, State::Handed, NOW).await, Err(NotReported::NoSuchMessage), "{name} {number}");
    }
}

/// From that second on, for everybody, whether or not the sweep was there.
#[tokio::test(start_paused = true)]
async fn a_message_expires_after_seven_days_and_is_gone_after_thirty() {
    let rig = Rig::new().await;
    let store = &rig.store;
    for n in 1..=3 {
        sent(store, &message("lead", &["vm-1"], n, NOW)).await;
    }
    report(store, "vm-1", 2, State::Handed, NOW + 5).await;
    report(store, "vm-1", 3, State::Confirmed, NOW + 5).await;
    let own = store.entry("lead", 1, NOW).await.expect("read").expect("there");
    let end = NOW + WAIT_S;
    assert_eq!(waits(store, "vm-1", end - 1).await, [1, 2]);
    assert_eq!(store.expire("vm-1", 9, end - 1).await, Ok(vec![]));
    assert_eq!(waits(store, "vm-1", end).await, [0; 0]);
    let seen = store.entry("vm-1", 1, end + 3).await.expect("read").expect("there");
    assert_eq!((seen.state, seen.since), (State::Expired, end));
    assert_eq!(store.report("vm-1", 1, State::Handed, end + 3).await, Err(NotReported::BadState(State::Expired)));
    assert_eq!(store.receivers(&own, end + 3).await, Ok(vec![("vm-1".into(), State::Expired, end)]));
    assert_eq!(open_of(&rig, "lead", "vm-1"), 2, "nobody wrote it down yet");

    let swept = store.expire("vm-1", 9, end + 100).await.expect("swept");
    assert_eq!(swept.iter().map(|e| (e.number, e.state, e.since, e.handed)).collect::<Vec<_>>(), [(1, State::Expired, end, false), (2, State::Expired, end, true)]);
    assert_eq!(store.expire("vm-1", 9, end + 200).await, Ok(vec![]), "once");
    assert_eq!(open_of(&rig, "lead", "vm-1"), 0);
    assert_eq!(store.entry("vm-1", 1, end + 300).await, Ok(Some(swept[0].clone())), "as it was seen before");
    assert_eq!(store.receivers(&own, end + 300).await, Ok(vec![("vm-1".into(), State::Expired, end)]));
    assert_eq!(store.name("vm-1").await.expect("read").map(|n| n.low), Some(4));

    // DynamoDB holds all of it still.
    let gone = NOW + KEEP_S;
    let there = |r: Result<Option<Entry>, Fault>| r.expect("read").is_some();
    assert!(there(store.entry("vm-1", 3, gone - 1).await) && there(store.entry("lead", 3, gone - 1).await));
    assert!(!there(store.entry("vm-1", 3, gone).await) && !there(store.entry("lead", 3, gone).await));
    assert!(store.body("id-lead-1", gone - 1).await.expect("read").is_some());
    assert_eq!(store.body("id-lead-1", gone).await, Ok(None));
    assert_eq!(store.report("vm-1", 3, State::Confirmed, gone).await, Err(NotReported::NoSuchMessage));
}

#[tokio::test(start_paused = true)]
async fn a_name_that_begins_anew_gets_nothing_older() {
    let rig = Rig::new().await;
    let store = &rig.store;
    sent(store, &message("lead", &["vm-1"], 1, NOW)).await;
    sent(store, &message("vm-1", &["lead"], 1, NOW)).await;
    let own = store.entry("lead", 1, NOW).await.expect("read").expect("there");
    assert!(matches!(store.newest("vm-1", 5, "first", 9, NOW).await, Ok(Newest::Yes(_))));
    let name = store.begin_anew("vm-1", "a", NOW + 10).await.expect("begun");
    assert_eq!((name.start, name.next, name.iat, name.jti.as_str()), (3, 3, 5, "first"), "the token stays the newest one");
    assert_eq!(store.begin_anew("vm-1", "a", NOW + 11).await, Ok(name.clone()), "the same beginning");
    for number in [1, 2] {
        assert_eq!(store.entry("vm-1", number, NOW + 10).await, Ok(None), "also not what the earlier one sent");
    }
    assert_eq!(waits(store, "vm-1", NOW + 10).await, [0; 0]);
    assert_eq!(store.report("vm-1", 1, State::Handed, NOW + 10).await, Err(NotReported::NoSuchMessage));
    assert_eq!(store.receivers(&own, NOW + 12).await, Ok(vec![("vm-1".into(), State::Expired, NOW + 12)]), "before the sweep");
    sent(store, &message("lead", &["vm-1"], 2, NOW + 13)).await;
    assert_eq!(waits(store, "vm-1", NOW + 13).await, [3], "what comes now is its own");
    let swept = store.expire("vm-1", 9, NOW + 14).await.expect("swept");
    assert_eq!(swept.iter().map(|e| (e.number, e.since)).collect::<Vec<_>>(), [(1, NOW + 14)]);
    assert_eq!(store.receivers(&own, NOW + 20).await, Ok(vec![("vm-1".into(), State::Expired, NOW + 14)]));
    assert_eq!((open_of(&rig, "lead", "vm-1"), waits(store, "vm-1", NOW + 14).await), (1, vec![3]));
    assert_eq!(store.name("vm-1").await.expect("read").map(|n| (n.start, n.low)), Some((3, 3)));
}

/// Number 2 was given out and cannot be read yet, while number 3 is at its end already.
#[tokio::test(start_paused = true)]
async fn a_missing_number_is_waited_for_a_few_minutes() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let place = |number: u64| format!("N#{number:012}");
    sent(store, &message("lead", &["vm-1"], 1, NOW)).await;
    let mut name = at(&rig, "NAMES", "vm-1");
    name["next"] = json!(3);
    rig.put("NAMES", "vm-1", name);
    sent(store, &message("lead", &["vm-1"], 2, NOW)).await;
    let two = at(&rig, "BOX#vm-1", &place(3));
    for number in [1, 3] {
        report(store, "vm-1", number, State::Handed, NOW).await;
        report(store, "vm-1", number, State::Confirmed, NOW).await;
    }
    let low = || async { store.name("vm-1").await.expect("read").expect("there").low };
    assert_eq!(store.expire("vm-1", 9, NOW + GAP_S - 1).await, Ok(vec![]));
    assert_eq!(low().await, 2);
    assert_eq!(store.waiting("vm-1", 0, 9, NOW + GAP_S - 1).await, Ok(Page { gap: Some(2), ..Page::default() }));
    rig.put("BOX#vm-1", &place(2), two);
    assert_eq!(waits(store, "vm-1", NOW + GAP_S - 1).await, [2]);
    // The same with a number that never comes.
    let mut name = at(&rig, "NAMES", "vm-1");
    name["next"] = json!(5);
    rig.put("NAMES", "vm-1", name);
    report(store, "vm-1", 2, State::Confirmed, NOW).await;
    sent(store, &message("lead", &["vm-1"], 3, NOW)).await;
    report(store, "vm-1", 5, State::Confirmed, NOW).await;
    assert_eq!(store.waiting("vm-1", 0, 9, NOW + GAP_S).await, Ok(Page::default()));
    assert_eq!(store.expire("vm-1", 9, NOW + GAP_S).await, Ok(vec![]));
    assert_eq!(low().await, 6);
}

/// The receiver has the message already, while a read of the direction's count comes from before it was sent.
#[tokio::test(start_paused = true)]
async fn an_end_waits_for_the_count_that_it_changes() {
    time_goes_on();
    let rig = Rig::new().await;
    let store = &rig.store;
    sent(store, &message("lead", &["vm-1"], 1, NOW)).await;
    let (entry, pair) = (at(&rig, "BOX#vm-1", "N#000000000001"), at(&rig, "PAIR#lead#vm-1", "P"));
    let mut name = at(&rig, "NAMES", "vm-1");
    name["next"] = json!(4);
    rig.put("NAMES", "vm-1", name);
    // The first message of a direction has no count before it, and one that is older than any send has none any more.
    let mut before = pair.clone();
    before["open"] = json!(0);
    rig.put("PAIR#lead#vm-1", "P", before);
    for (number, from) in [(2, "vm-2"), (3, "vm-3")] {
        let mut theirs = entry.clone();
        theirs["from"] = json!(from);
        rig.put("BOX#vm-1", &format!("N#{number:012}"), theirs);
    }
    for (number, from) in [(1, "lead"), (2, "vm-2")] {
        let place = format!("PAIR#{from}#vm-1");
        rig.cloud.trouble(Service::Table, &format!("GetItem {place}"), Trouble::Late(Duration::from_secs(1)), 1);
        let before = rig.calls().len();
        let (reported, ()) = tokio::join!(store.report("vm-1", number, State::Confirmed, NOW + 1), async {
            until(|| rig.calls()[before..].iter().any(|call| call.contains(&place))).await;
            rig.put(&place, "P", pair.clone());
        });
        assert_eq!(reported.map(|(entry, changed)| (entry.state, changed)), Ok((State::Confirmed, true)));
        assert_eq!(open_of(&rig, from, "vm-1"), 0, "{from}");
    }
    assert_eq!(store.report("vm-1", 3, State::Confirmed, NOW + GAP_S - 1).await, Err(NotReported::Busy));
    assert!(store.report("vm-1", 3, State::Confirmed, NOW + GAP_S).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn the_sweep_goes_in_steps_and_hides_nothing() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let new = |n, at| Sending { per_hour: 1_000, ..message("lead", &["vm-1"], n, at) };
    for n in 1..=5 {
        sent(store, &new(n, NOW)).await;
    }
    let low = || async { store.name("vm-1").await.expect("read").expect("there").low };
    let end = NOW + WAIT_S;
    // One that a newer relay wrote, one that cannot be read, a young one between old ones, and an old one behind it.
    let mut later = at(&rig, "BOX#vm-1", "N#000000000003");
    later["state"] = json!("later");
    rig.put("BOX#vm-1", "N#000000000003", later);
    sent(store, &new(6, NOW + 60)).await;
    sent(store, &new(7, NOW + 1)).await;
    sent(store, &new(8, NOW + 2)).await;
    rig.put("BOX#vm-1", "N#000000000008", json!({ "dir": "in", "id": 5 }));
    assert_eq!(numbers_of(&store.expire("vm-1", 2, end + 5).await.expect("swept")), [1, 2]);
    assert_eq!(low().await, 3);
    assert_eq!(numbers_of(&store.expire("vm-1", 2, end + 5).await.expect("swept")), [4, 5]);
    assert_eq!(low().await, 3, "what cannot be read may wait still");
    assert_eq!(numbers_of(&store.expire("vm-1", 2, end + 5).await.expect("swept")), [7], "fewer than two: no more");
    assert_eq!(waits(store, "vm-1", end + 5).await, [6]);
    assert_eq!(store.entry("vm-1", 8, end + 5).await, Err(Fault::Malformed));
    let own = store.entry("lead", 8, end + 5).await.expect("read").expect("there");
    assert_eq!(store.receivers(&own, end + 5).await, Ok(vec![("vm-1".into(), State::Unknown, NOW + 2)]));
    assert_eq!(store.expire("nobody", 9, NOW).await, Ok(vec![]));
    // An entry that cannot be read now and can be read later, behind nothing else that waits.
    sent(store, &message("lead", &["vm-2"], 9, NOW)).await;
    let whole = at(&rig, "BOX#vm-2", "N#000000000001");
    let own = store.entry("lead", 9, NOW).await.expect("read").expect("there");
    rig.put("BOX#vm-2", "N#000000000001", json!({ "id": "another", "state": "confirmed", "dir": "in", "from": "lead", "kind": "text", "size": 1, "json": 3, "files": 0, "since": 5, "at": NOW, "handed": true }));
    assert_eq!(store.receivers(&own, NOW).await, Ok(vec![("vm-2".into(), State::Unknown, NOW)]), "the state of another message");
    rig.put("BOX#vm-2", "N#000000000001", json!({ "dir": "in", "id": 5 }));
    assert_eq!(store.expire("vm-2", 9, NOW).await, Ok(vec![]));
    rig.put("BOX#vm-2", "N#000000000001", whole);
    assert_eq!(waits(store, "vm-2", NOW).await, [1]);
}

#[tokio::test(start_paused = true)]
async fn the_newest_token_of_a_name_counts() {
    let rig = Rig::new().await;
    let store = &rig.store;
    assert_eq!(store.name("lead").await, Ok(None));
    let first = Name { next: 1, start: 1, low: 1, iat: 100, jti: "a".into(), exp: 700, fresh: String::new() };
    assert_eq!(store.newest("lead", 100, "a", 700, NOW).await, Ok(Newest::Yes(first.clone())));
    assert_eq!(store.name("lead").await, Ok(Some(first.clone())));
    let calls = rig.calls().len();
    assert_eq!(store.newest("lead", 100, "a", 700, NOW + 1).await, Ok(Newest::Yes(first.clone())));
    assert_eq!(rig.calls().len(), calls + 1, "one read, no write");
    assert_eq!(store.newest("lead", 100, "b", 700, NOW).await, Ok(Newest::Replaced), "another one of the same second");
    assert_eq!(store.newest("lead", 99, "c", 700, NOW).await, Ok(Newest::Replaced));
    sent(store, &message("vm-1", &["lead"], 1, NOW)).await;
    let second = Name { next: 2, iat: 101, jti: "d".into(), exp: 701, ..first };
    assert_eq!(store.newest("lead", 101, "d", 701, NOW + 5).await, Ok(Newest::Yes(second)));
    assert_eq!(rig.another().newest("lead", 100, "a", 700, NOW).await, Ok(Newest::Replaced), "for another process too");
    assert_eq!(at(&rig, "NAMES", "lead")["ttl"], NOW + 5 + 37 * DAY_S);
    // A name that somebody wrote to first has its messages.
    sent(store, &message("vm-1", &["vm-9"], 2, NOW)).await;
    assert!(matches!(store.newest("vm-9", 5, "e", 9, NOW).await, Ok(Newest::Yes(n)) if n.next == 2 && n.start == 1));
    // An item that is not of its form is nobody's.
    rig.put("NAMES", "vm-8", json!({ "next": "3" }));
    assert_eq!(store.newest("vm-8", 5, "e", 9, NOW).await, Err(Fault::Malformed));
}

#[tokio::test(start_paused = true)]
async fn the_owners_entries_are_read_whole() {
    let rig = Rig::new().await;
    let store = &rig.store;
    assert_eq!(store.control().await, Ok(Control::default()));
    for i in 0..250 {
        rig.put("CONTROL", &format!("NAME#vm-{i}"), json!({ "at": i, "released": 0 }));
    }
    rig.put("CONTROL", "SWITCH", json!({ "on": true, "at": 8 }));
    rig.put("CONTROL", "PAUSE#lead#vm-1", json!({ "lifted": 9, "ttl": 10 }));
    rig.cloud.trouble(Service::Table, "Query", Trouble::ShortPage(7), 5);
    let control = store.control().await.expect("read");
    assert_eq!((control.on, control.at, control.blocked.len(), control.lifted.len()), (true, 8, 250, 1));
}

#[tokio::test(start_paused = true)]
async fn all_names_in_their_order() {
    let rig = Rig::new().await;
    let store = &rig.store;
    assert_eq!(store.names(None, 5).await, Ok(vec![]));
    let mut names = ["a", "a-1", "a1", "aa", "b-2", "b0", "vm-1", "vm-10", "vm-2", "zz"];
    for name in names {
        store.newest(name, 1, "j", 2, NOW).await.expect("shown");
    }
    names.sort_unstable();
    // DynamoDB ends a page where it likes.
    rig.cloud.trouble(Service::Table, "Query", Trouble::ShortPage(2), 1_000);
    for limit in [1, 3, 10, 20] {
        let mut found: Vec<String> = Vec::new();
        loop {
            let next = store.names(found.last().map(String::as_str), limit).await.expect("read");
            assert!(next.len() <= limit as usize);
            let last = next.len() < limit as usize;
            found.extend(next);
            if last {
                break;
            }
        }
        assert_eq!(found, names, "{limit} at a time");
    }
}

#[tokio::test(start_paused = true)]
async fn files_have_a_day_and_uploads_a_day() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let midnight = NOW - 5 * HOUR_S;
    assert_eq!(store.day("lead", 600_000_000, NOW).await, Ok(true));
    assert_eq!(store.day("lead", 400_000_001, NOW).await, Ok(false));
    assert_eq!(store.day("lead", 400_000_000, NOW).await, Ok(true), "a refused one was not counted");
    assert_eq!(store.day("lead", 1, midnight + DAY_S - 1).await, Ok(false));
    assert_eq!(store.day("lead", 1, midnight + DAY_S).await, Ok(true), "the next day in UTC");
    assert_eq!(store.day("vm-1", u64::MAX, NOW).await, Ok(false));
    assert_eq!(rig.items("DAY#lead").into_iter().map(|(day, item)| (day, item["bytes"].as_u64())).collect::<Vec<_>>(), [("2026-12-28".into(), Some(1_000_000_000)), ("2026-12-29".into(), Some(1))]);

    let file = FileToUpload { name: "a b.md".into(), size: 7, sha256: "0a".repeat(32) };
    store.announce("lead", "up-1", &file, NOW).await.expect("kept");
    // Its bytes have an hour, and no message can take it before they were there and searched.
    assert_eq!(store.expected("lead", "up-1", NOW + UPLOAD_S - 1).await, Ok(Some(file.clone())));
    assert_eq!(store.expected("lead", "up-1", NOW + UPLOAD_S).await, Ok(None));
    assert_eq!(store.expected("vm-1", "up-1", NOW).await, Ok(None), "another name's");
    assert_eq!(store.expected("lead", "up-2", NOW).await, Ok(None));
    assert_eq!(store.brought("lead", "up-1", "id-1", NOW).await, Ok(None));
    let other = FileToUpload { sha256: "0b".repeat(32), ..file.clone() };
    assert!(store.arrived("lead", "up-1", &other).await.is_err(), "it was announced anew");
    assert!(store.arrived("lead", "up-2", &file).await.is_err(), "nothing is made of one that was never announced");
    for _ in 0..2 {
        store.arrived("lead", "up-1", &file).await.expect("kept");
    }
    assert_eq!(store.brought("lead", "up-1", "id-1", NOW + DAY_S - 1).await, Ok(Some(file.clone())));
    assert_eq!(store.brought("lead", "up-1", "id-1", NOW + DAY_S).await, Ok(None));
    assert_eq!(store.brought("vm-1", "up-1", "id-1", NOW).await, Ok(None), "another name's");
    // One message takes it, as often as it wants.
    for (id, taken) in [("id-1", true), ("id-2", false), ("id-1", true)] {
        assert_eq!(store.take_upload("lead", "up-1", id).await, Ok(taken), "{id}");
        assert_eq!(store.brought("lead", "up-1", id, NOW).await, Ok(taken.then(|| file.clone())), "{id}");
    }
    assert_eq!(store.take_upload("lead", "up-2", "id-1").await, Ok(false));
    assert_eq!(rig.items("UPLOAD#lead"), [("up-1".into(), json!({ "file": "a b.md", "size": 7, "sha256": "0a".repeat(32), "ttl": NOW + DAY_S, "found": "", "id": "id-1" }))]);

    let counts = |n| BTreeMap::from([("busy", n), ("not_allowed", 1)]);
    store.refused("-", &counts(2), NOW).await.expect("counted");
    store.refused("-", &counts(3), NOW + 60).await.expect("counted");
    store.refused("-", &BTreeMap::from([("paused", 4)]), NOW + 90).await.expect("counted");
    let hour = (NOW / 3_600).to_string();
    assert_eq!(rig.items("REFUSED#-"), [(hour, json!({ "busy": 5, "not_allowed": 2, "paused": 4, "ttl": NOW + 90 + KEEP_S }))]);
}

/// Every trouble that a call can meet, and how often in a row: once, which the client gets over by itself, or as often as it
/// tries, so that the store hears of it. The fourth meets the store's own repeat.
fn troubles(call: &str) -> Vec<(String, Trouble, u32)> {
    let status = |code, name| Trouble::Status(code, name);
    let all = [
        status(500, "InternalServerError"),
        status(400, "ValidationException"),
        Trouble::Late(Duration::from_secs(60)),
        Trouble::HangUp,
        Trouble::Lost,
        Trouble::Garbage,
        Trouble::Huge,
        Trouble::Throttle,
        Trouble::Cut,
        Trouble::Conflict,
    ];
    all.into_iter().flat_map(|trouble| [1, 3, 4].map(|times| (call.to_string(), trouble.clone(), times))).collect()
}

/// The entries of a name that this message has there.
fn copies(rig: &Rig, name: &str, id: &str) -> Vec<String> {
    rig.items(&format!("BOX#{name}")).into_iter().filter(|(_, item)| item["id"] == id).map(|(number, _)| number).collect()
}

/// Sends until there is an answer that lasts, as the sender's program does.
async fn insists(store: &Store, new: &Sending) -> Result<Placed, NotSent> {
    for _ in 0..20 {
        match store.send(new, &nothing_lifted()).await {
            Err(NotSent::Busy | NotSent::Fault(_)) => {}
            Err(NotSent::Before(Before::Same(placed))) => return Ok(placed),
            answer => return answer,
        }
    }
    panic!("no answer that lasts")
}

/// The numbers of a name have no gap, and each direction counts the messages that are not at their end. After 7 days without
/// a send it begins to count anew.
fn check(rig: &Rig, names: &[&str]) {
    for name in names {
        let entries = rig.items(&format!("BOX#{name}"));
        let numbers: Vec<String> = (1..=entries.len()).map(|n| format!("N#{n:012}")).collect();
        assert_eq!(entries.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(), numbers, "{name}: no gap, none twice");
        if !entries.is_empty() {
            assert_eq!(at(rig, "NAMES", name)["next"], entries.len() + 1, "{name}");
        }
        for from in names {
            let open = |item: &Json| item["dir"] == "in" && item["from"] == *from && ["stored", "handed", "waiting_owner"].contains(&item["state"].as_str().unwrap_or_default());
            let since = at(rig, &format!("PAIR#{from}#{name}"), "P")["since"].as_u64().unwrap_or(0);
            let counted = entries.iter().filter(|(_, item)| open(item) && item["at"].as_u64() >= Some(since)).count() as u64;
            assert_eq!(open_of(rig, from, name), counted, "from {from} to {name}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_send_tells_the_truth_whatever_call_fails() {
    time_goes_on();
    async fn begun() -> Rig {
        let rig = Rig::new().await;
        sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
        rig
    }
    let new = || Sending { re: Some(1), ..message("lead", &["vm-1"], 2, NOW) };
    let rig = begun().await;
    let done = rig.calls().len();
    sent(&rig.store, &new()).await;
    let calls: BTreeSet<String> = rig.calls().split_off(done).into_iter().collect();
    assert_eq!(calls.len(), 7, "{calls:?}");
    let stored = at_once(calls.iter().flat_map(|call| troubles(call)).map(|(call, trouble, times)| async move {
        let what = format!("{call} meets {trouble:?} x {times}");
        let rig = begun().await;
        rig.cloud.trouble(Service::Table, &call, trouble, times);
        let answer = rig.store.send(&new(), &nothing_lifted()).await;
        let there = copies(&rig, "vm-1", "id-lead-2").len();
        match &answer {
            Ok(placed) => assert_eq!((there, placed.number, placed.to[0].1), (1, 2, 2), "{what}"),
            Err(NotSent::Fault(_) | NotSent::Busy) => assert_eq!(there, 0, "{what}: {answer:?}"),
            Err(other) => panic!("{what}: {other:?}"),
        }
        let placed = insists(&rig.another(), &new()).await.expect(&what);
        assert_eq!((placed.number, copies(&rig, "vm-1", "id-lead-2").len(), copies(&rig, "lead", "id-lead-2").len()), (2, 1, 1), "{what}");
        check(&rig, &["lead", "vm-1"]);
        let direction = at(&rig, "PAIR#lead#vm-1", "P");
        assert_eq!((direction["count"].as_u64(), direction["paused"].as_u64()), (Some(2), Some(0)), "{what}");
        answer.is_ok()
    }))
    .await;
    assert!(stored.contains(&true) && stored.contains(&false), "some got through, some did not");
}

/// The answer to the transaction is lost, and the look for the message fails as well.
#[tokio::test(start_paused = true)]
async fn a_message_that_may_be_there_is_looked_for_again() {
    time_goes_on();
    at_once([(3, 3), (3, 9), (300, 3)].map(|(lost, looks)| async move {
        let rig = Rig::new().await;
        let new = message("lead", &["vm-1"], 1, NOW);
        rig.cloud.trouble(Service::Table, "TransactWriteItems", Trouble::Lost, lost);
        let break_the_look = async {
            until(|| rig.calls().iter().any(|c| c.contains("TransactWriteItems"))).await;
            rig.cloud.trouble(Service::Table, "GetItem SEND#", Trouble::HangUp, looks);
        };
        let nothing = nothing_lifted();
        let (answer, ()) = tokio::join!(rig.store.send(&new, &nothing), break_the_look);
        assert!(answer.is_ok(), "{lost} {looks}: {answer:?}");
        assert_eq!(copies(&rig, "vm-1", "id-lead-1").len(), 1);
    }))
    .await;
}

/// The last write that a send may do happens, and nobody says so.
#[tokio::test(start_paused = true)]
async fn a_message_of_the_last_repeat_is_found() {
    time_goes_on();
    let rig = Rig::new().await;
    rig.cloud.trouble(Service::Table, "TransactWriteItems", Trouble::Conflict, REPEATS);
    rig.cloud.trouble(Service::Table, "TransactWriteItems", Trouble::Lost, 3);
    let placed = sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
    assert_eq!((placed.number, copies(&rig, "vm-1", "id-lead-1").len()), (1, 1));
    assert_eq!(rig.calls().iter().filter(|c| c.contains("TransactWriteItems")).count(), REPEATS as usize + 3, "all were used");
}

/// Does `work` while somebody else changes one item: after its next `call` was done and before it hears of that.
async fn meanwhile<T>(rig: &Rig, call: &str, work: impl Future<Output = T>, pk: &str, sk: &str, change: impl FnOnce(&mut Json)) -> T {
    let before = rig.calls().len();
    rig.cloud.trouble(Service::Table, call, Trouble::Late(Duration::from_secs(5)), 1);
    let changed = async {
        until(|| rig.calls()[before..].iter().any(|c| c.contains(call))).await;
        let mut item = at(rig, pk, sk);
        change(&mut item);
        rig.put(pk, sk, item);
    };
    tokio::join!(work, changed).0
}

/// Sends while somebody changes an item between the reads and the transaction.
async fn sent_while(rig: &Rig, new: &Sending, pk: &str, sk: &str, change: impl FnOnce(&mut Json)) -> Result<Placed, NotSent> {
    meanwhile(rig, "PutItem MSG#", rig.store.send(new, &nothing_lifted()), pk, sk, change).await
}

#[tokio::test(start_paused = true)]
async fn a_send_sees_what_changes_under_it() {
    time_goes_on();
    // Numbers that others took, whether or not their entries are there still.
    for name in ["lead", "vm-1"] {
        let rig = Rig::new().await;
        sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
        let placed = sent_while(&rig, &message("lead", &["vm-1"], 2, NOW), "NAMES", name, |item| item["next"] = json!(9)).await.expect("sent");
        assert_eq!((placed.number, placed.to[0].1), if name == "lead" { (9, 2) } else { (2, 9) });
        assert_eq!(at(&rig, "NAMES", name)["next"], 10);
    }
    // A new beginning: the receiver hears nothing of what its name got before, and the sender has no such message any more.
    let answer = || Sending { re: Some(1), ..message("lead", &["vm-1"], 2, NOW) };
    let rig = Rig::new().await;
    sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
    sent_while(&rig, &answer(), "NAMES", "vm-1", |item| item["start"] = json!(2)).await.expect("sent");
    assert_eq!(at(&rig, "BOX#vm-1", "N#000000000002")["re"], Json::Null);
    let rig = Rig::new().await;
    sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
    assert_eq!(sent_while(&rig, &answer(), "NAMES", "lead", |item| item["start"] = json!(2)).await, Err(NotSent::NoSuchMessage));
    // The same message from another process, which this one did not see when it read the names.
    let rig = Rig::new().await;
    let new = message("lead", &["vm-1"], 1, NOW);
    let there = json!({ "id": "first", "n": 1, "to": [{ "name": "vm-1", "n": 1 }], "hash": new.hash, "at": NOW, "ttl": NOW + SEND_KEEP_S });
    let placed = Placed { id: "first".into(), number: 1, at: NOW, to: vec![("vm-1".into(), 1)] };
    assert_eq!(sent_while(&rig, &new, "SEND#lead", &new.client_id, |item| *item = there).await, Err(NotSent::Before(Before::Same(placed))));
    assert_eq!(rig.items("BOX#vm-1"), []);
}

#[tokio::test(start_paused = true)]
async fn a_pause_is_told_once_whatever_call_fails() {
    time_goes_on();
    at_once(troubles("UpdateItem PAIR#").into_iter().map(|(call, trouble, times)| async move {
        let what = format!("{trouble:?} x {times}");
        let rig = Rig::new().await;
        let new = |n| Sending { per_hour: 1, ..message("lead", &["vm-1"], n, NOW) };
        sent(&rig.store, &new(1)).await;
        rig.cloud.trouble(Service::Table, &call, trouble, times);
        let mut told = Vec::new();
        for n in [2, 2, 3, 2, 3, 2, 3] {
            match rig.store.send(&new(n), &nothing_lifted()).await {
                Err(NotSent::Paused { began, until, .. }) => told.push((began, until)),
                Err(NotSent::Fault(_)) if told.is_empty() => {}
                other => panic!("{what}: {other:?}"),
            }
        }
        assert_eq!(told.iter().filter(|(began, _)| *began).count(), 1, "{what}: {told:?}");
        assert!(told[0].0 && told.iter().all(|(_, until)| *until == NOW + PAUSE_S), "{what}: {told:?}");
    }))
    .await;
}

#[tokio::test(start_paused = true)]
async fn an_end_counts_once_whatever_call_fails() {
    time_goes_on();
    let calls = ["GetItem NAMES", "GetItem BOX#", "GetItem PAIR#", "UpdateItem BOX#", "TransactWriteItems"];
    at_once(calls.into_iter().flat_map(troubles).map(|(call, trouble, times)| async move {
        let what = format!("{call} meets {trouble:?} x {times}");
        let rig = Rig::new().await;
        let store = &rig.store;
        sent(store, &message("lead", &["vm-1"], 1, NOW)).await;
        sent(store, &message("lead", &["vm-1"], 2, NOW)).await;
        rig.cloud.trouble(Service::Table, &call, trouble, times);
        for (state, now, open) in [(State::Handed, NOW + 1, 2), (State::Confirmed, NOW + 10, 1)] {
            let (mut changes, mut answers) = (0, 0);
            for later in 0..8 {
                match store.report("vm-1", 1, state, now + later).await {
                    Ok((entry, changed)) => {
                        assert_eq!(entry.state, state, "{what}");
                        answers += 1;
                        changes += u32::from(changed);
                    }
                    Err(NotReported::Fault(_) | NotReported::Busy) => {}
                    Err(other) => panic!("{what}: {other:?}"),
                }
            }
            assert!(answers >= 4 && changes == 1, "{what}: {answers} answers, {changes} changes");
            assert_eq!(open_of(&rig, "lead", "vm-1"), open, "{what}");
        }
        check(&rig, &["lead", "vm-1"]);
    }))
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_sweep_goes_on_after_a_fault() {
    time_goes_on();
    let now = NOW + WAIT_S + 5;
    let calls = ["GetItem NAMES", "Query", "GetItem PAIR#", "TransactWriteItems", "UpdateItem NAMES", "GetItem BOX#"];
    at_once(calls.into_iter().flat_map(troubles).map(|(call, trouble, times)| async move {
        let what = format!("{call} meets {trouble:?} x {times}");
        let rig = Rig::new().await;
        for n in 1..=4 {
            sent(&rig.store, &message("lead", &["vm-1"], n, NOW)).await;
        }
        rig.cloud.trouble(Service::Table, &call, trouble, times);
        let mut ended = Vec::new();
        for _ in 0..8 {
            ended.extend(rig.store.expire("vm-1", 3, now).await.unwrap_or_default());
        }
        assert_eq!(numbers_of(&ended), [1, 2, 3, 4], "{what}: each once");
        assert_eq!((open_of(&rig, "lead", "vm-1"), at(&rig, "NAMES", "vm-1")["low"].as_u64()), (0, Some(5)), "{what}");
    }))
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_token_and_a_new_beginning_survive_a_fault() {
    time_goes_on();
    let calls = ["GetItem NAMES", "Query", "UpdateItem NAMES"];
    at_once(calls.into_iter().flat_map(troubles).map(|(call, trouble, times)| async move {
        let what = format!("{call} meets {trouble:?} x {times}");
        let rig = Rig::new().await;
        rig.cloud.trouble(Service::Table, &call, trouble.clone(), times);
        assert_eq!(insist(|| rig.store.newest("vm-1", 7, "j", 9, NOW)).await, insist(|| rig.store.newest("vm-1", 7, "j", 9, NOW)).await, "{what}");
        sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
        rig.cloud.trouble(Service::Table, &call, trouble, times);
        insist(|| rig.store.begin_anew("vm-1", "a", NOW)).await;
        let name = insist(|| rig.store.name("vm-1")).await;
        assert_eq!(name.map(|n| (n.start, n.next, n.iat)), Some((2, 2, 7)), "{what}");
    }))
    .await;
}

/// What comes while a new beginning is repeated is the new holder's.
#[tokio::test(start_paused = true)]
async fn a_new_beginning_hides_nothing_that_comes_after_it() {
    time_goes_on();
    let rig = Rig::new().await;
    sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
    rig.cloud.trouble(Service::Table, "UpdateItem NAMES/vm-1", Trouble::Lost, 3);
    let (store, new) = (rig.another(), message("lead", &["vm-1"], 2, NOW));
    let (begun, _) = tokio::join!(rig.store.begin_anew("vm-1", "a", NOW), async {
        until(|| rig.calls().iter().any(|c| c.contains("UpdateItem NAMES/vm-1"))).await;
        sent(&store, &new).await
    });
    assert_eq!(begun.map(|n| (n.start, n.next)), Ok((2, 3)));
    assert_eq!(waits(&rig.store, "vm-1", NOW).await, [2]);
}

/// Its holder's program repeats what had no answer, perhaps after others wrote to the name already.
#[tokio::test(start_paused = true)]
async fn a_beginning_is_made_once_for_each_id() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let begin = async |id: &str| store.begin_anew("vm-1", id, NOW).await.map(|n| (n.start, n.next, n.fresh));
    assert_eq!(begin("a").await, Ok((1, 1, "a".into())), "a name that nobody wrote to remembers it too");
    sent(store, &message("lead", &["vm-1"], 1, NOW)).await;
    assert!(matches!(store.newest("vm-1", 5, "j", 9, NOW).await, Ok(Newest::Yes(n)) if n.fresh == "a"));
    assert_eq!(begin("a").await, Ok((1, 2, "a".into())));
    assert_eq!(waits(store, "vm-1", NOW).await, [1]);
    assert_eq!(begin("b").await, Ok((2, 2, "b".into())));
    assert_eq!(waits(store, "vm-1", NOW).await, [0; 0]);
}

/// Of two holders the later one counts, whoever writes last.
#[tokio::test(start_paused = true)]
async fn a_name_never_goes_back_to_an_older_holder() {
    time_goes_on();
    let rig = Rig::new().await;
    sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
    let later = |item: &mut Json| (item["start"], item["next"]) = (json!(9), json!(9));
    let begun = meanwhile(&rig, "GetItem NAMES/vm-1", rig.store.begin_anew("vm-1", "a", NOW), "NAMES", "vm-1", later).await;
    assert_eq!(begun.map(|n| (n.start, n.next)), Ok((9, 9)));
    let later = |item: &mut Json| (item["iat"], item["jti"], item["exp"]) = (json!(NOW + 5), json!("later"), json!(NOW + 9));
    let shown = meanwhile(&rig, "GetItem NAMES/vm-1", rig.store.newest("vm-1", NOW, "j", NOW + 9, NOW), "NAMES", "vm-1", later).await;
    assert_eq!(shown, Ok(Newest::Replaced));
    let name = at(&rig, "NAMES", "vm-1");
    assert_eq!((&name["start"], &name["iat"], &name["jti"]), (&json!(9), &json!(NOW + 5), &json!("later")));
}

/// Asks until there is an answer.
async fn insist<T, F: Future<Output = Result<T, Fault>>>(mut ask: impl FnMut() -> F) -> T {
    for _ in 0..20 {
        if let Ok(answer) = ask().await {
            return answer;
        }
    }
    panic!("never answered")
}

/// A number from 0 to below `n`; each walk has a seed of its own, which a failure names.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize]
    }
}

/// Several processes, each with its own client.
fn processes(rig: &Rig, n: usize) -> Vec<Store> {
    (0..n).map(|_| rig.another()).collect()
}

#[tokio::test(start_paused = true)]
async fn many_at_once_get_numbers_without_a_gap() {
    time_goes_on();
    let rig = Rig::new().await;
    let stores = processes(&rig, 3);
    const SENDERS: [&str; 6] = ["vm-1", "vm-2", "vm-3", "vm-4", "vm-5", "vm-6"];
    let sends = SENDERS.iter().zip(stores.iter().cycle()).map(|(from, store)| {
        let store = store.clone();
        async move {
            let mut placed = Vec::new();
            for n in 0..8 {
                // Everybody writes to lead, and some to a neighbour with the same message.
                let next = SENDERS[(n as usize + 1) % 6];
                let to = if n % 2 == 0 || next == *from { vec!["lead"] } else { vec!["lead", next] };
                let new = message(from, &to, n, NOW + n);
                placed.push((new.id.clone(), insists(&store, &new).await.expect("sent")));
            }
            placed
        }
    });
    // Lead takes each message that is new to it, and reports; a sweep moves `low` on meanwhile.
    let (store, sweeper) = (stores[1].clone(), stores[2].clone());
    let (all, seen, ()) = tokio::join!(
        at_once(sends.collect::<Vec<_>>()),
        async {
            let (mut last, mut seen) = (0, Vec::new());
            while seen.len() < 48 {
                for entry in insist(|| store.waiting("lead", last, 5, NOW + 9)).await.entries {
                    last = entry.number;
                    assert!(retry_report(&store, "lead", entry.number, State::Handed).await, "handed over once");
                    if entry.number % 3 > 0 {
                        assert!(retry_report(&store, "lead", entry.number, State::Confirmed).await, "ended once");
                    }
                    seen.push(entry.id);
                }
            }
            seen
        },
        async {
            for _ in 0..30 {
                assert_eq!(sweeper.expire("lead", 9, NOW + 9).await.unwrap_or_default(), [], "nothing is old");
            }
        }
    );
    let placed: BTreeMap<String, Placed> = all.into_iter().flatten().collect();
    assert_eq!(placed.len(), 48);
    assert_eq!(seen.iter().collect::<BTreeSet<_>>().len(), 48, "each once");
    assert!(seen.iter().zip(1..).all(|(id, n)| placed[id].to[0] == ("lead".to_string(), n)), "in the order of the numbers, which are those that the senders heard");
    let names = ["lead", "vm-1", "vm-2", "vm-3", "vm-4", "vm-5", "vm-6"];
    check(&rig, &names);
    let left: Vec<u64> = (1..=48).filter(|n| n % 3 == 0).collect();
    assert_eq!(waits(&rig.store, "lead", NOW + 9).await, left, "a low that moved meanwhile hides none");
    insist(|| rig.store.expire("lead", 9, NOW + 9)).await;
    assert_eq!((rig.store.name("lead").await.expect("read").map(|n| n.low), waits(&rig.store, "lead", NOW + 9).await), (Some(3), left));
}

/// Reports until there is an answer that lasts; whether it changed something.
async fn retry_report(store: &Store, name: &str, number: u64, state: State) -> bool {
    loop {
        match store.report(name, number, state, NOW + 9).await {
            Ok((_, changed)) => return changed,
            Err(NotReported::Busy) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_same_message_many_times_is_one() {
    time_goes_on();
    let rig = Rig::new().await;
    let new = message("lead", &["vm-1", "vm-2"], 1, NOW);
    let answers = at_once(processes(&rig, 4).into_iter().chain(processes(&rig, 4)).map(|store| {
        let new = new.clone();
        async move { store.send(&new, &nothing_lifted()).await }
    }))
    .await;
    let first = answers.iter().find_map(|a| a.as_ref().ok()).expect("one sent it").clone();
    for answer in &answers {
        assert!(matches!(answer, Ok(p) | Err(NotSent::Before(Before::Same(p))) if *p == first) || *answer == Err(NotSent::Busy), "{answer:?}");
    }
    assert_eq!(answers.iter().filter(|a| a.is_ok()).count(), 1, "only one of them pushes it");
    assert_eq!((copies(&rig, "vm-1", "id-lead-1").len(), copies(&rig, "vm-2", "id-lead-1").len(), copies(&rig, "lead", "id-lead-1").len()), (1, 1, 1));
    check(&rig, &["lead", "vm-1", "vm-2"]);
}

#[tokio::test(start_paused = true)]
async fn many_at_once_begin_one_pause_and_fill_one_inbox() {
    time_goes_on();
    let rig = Rig::new().await;
    let race = |per_hour, from: &'static str, first: u64| {
        let stores = processes(&rig, 3);
        at_once((0..12).map(move |n| {
            let store = stores[n as usize % 3].clone();
            async move { insists(&store, &Sending { per_hour, ..message(from, &["vm-1"], first + n, NOW) }).await }
        }))
    };
    let answers = race(5, "lead", 0).await;
    let began = |b| answers.iter().filter(|a| matches!(a, Err(NotSent::Paused { began, .. }) if *began == b)).count();
    assert_eq!((answers.iter().filter(|a| a.is_ok()).count(), began(true), began(false)), (5, 1, 6));

    for n in 0..45 {
        insists(&rig.store, &Sending { per_hour: 1_000, ..message("vm-2", &["vm-1"], n, NOW) }).await.expect("sent");
    }
    let answers = race(1_000, "vm-2", 100).await;
    let full = answers.iter().filter(|a| **a == Err(NotSent::InboxFull { name: "vm-1".into() })).count();
    assert_eq!((answers.iter().filter(|a| a.is_ok()).count(), full), (5, 7));
    check(&rig, &["lead", "vm-1", "vm-2"]);
}

/// The receiver's report, another one, and the sweep, at the second in which the message expires.
#[tokio::test(start_paused = true)]
async fn a_message_has_one_end() {
    time_goes_on();
    let end = NOW + WAIT_S;
    let ends = at_once((1..=24).map(|seed| async move {
        let rig = Rig::new().await;
        sent(&rig.store, &message("lead", &["vm-1"], 1, NOW)).await;
        let stores = processes(&rig, 4);
        let mut dice = Dice(seed << 40 | seed);
        let mut later = || tokio::time::sleep(Duration::from_millis(dice.below(3) * 100));
        let (waits, mut races) = ([later(), later(), later(), later()], Vec::new());
        for (i, (store, wait)) in stores.into_iter().zip(waits).enumerate() {
            races.push(async move {
                wait.await;
                match i {
                    0 => usize::from(matches!(store.report("vm-1", 1, State::Confirmed, end - 1).await, Ok((_, true)))),
                    1 => usize::from(matches!(store.report("vm-1", 1, State::Failed, end - 1).await, Ok((_, true)))),
                    _ => store.expire("vm-1", 9, end).await.expect("swept").len(),
                }
            });
        }
        assert_eq!(at_once(races).await.iter().sum::<usize>(), 1, "one of them ended it");
        assert_eq!(open_of(&rig, "lead", "vm-1"), 0);
        check(&rig, &["lead", "vm-1"]);
        at(&rig, "BOX#vm-1", "N#000000000001")["state"].as_str().map(str::to_string)
    }))
    .await;
    assert_eq!(ends.into_iter().collect::<BTreeSet<_>>().len(), 3, "each of them won at some time");
}

/// Messages of one direction that end at the same time are each taken off its count.
#[tokio::test(start_paused = true)]
async fn many_ends_at_once_are_all_counted() {
    time_goes_on();
    let rig = Rig::new().await;
    for n in 1..=9 {
        sent(&rig.store, &message("lead", &["vm-1"], n, NOW)).await;
    }
    let stores = processes(&rig, 3);
    let ended = at_once((1..=8).map(|n| {
        let store = stores[n as usize % 3].clone();
        async move { retry_report(&store, "vm-1", n, State::Confirmed).await }
    }))
    .await;
    assert_eq!(ended, [true; 8]);
    assert_eq!(open_of(&rig, "lead", "vm-1"), 1);
    check(&rig, &["lead", "vm-1"]);
}

#[tokio::test(start_paused = true)]
async fn many_at_once_agree_on_the_token_the_day_and_the_counts() {
    time_goes_on();
    let rig = Rig::new().await;
    let stores = processes(&rig, 3);
    let shown = at_once((1..=9).map(|iat| {
        let store = stores[iat as usize % 3].clone();
        async move { (iat, insist(|| store.newest("lead", iat, "j", iat + 9, NOW)).await) }
    }))
    .await;
    assert_eq!(rig.store.name("lead").await.expect("read").map(|n| (n.iat, n.exp)), Some((9, 18)));
    assert!(shown.iter().all(|(iat, newest)| matches!(newest, Newest::Yes(n) if n.iat == *iat) || *iat < 9));
    for (iat, _) in shown {
        assert_eq!(rig.store.newest("lead", iat, "j", iat + 9, NOW).await == Ok(Newest::Replaced), iat < 9);
    }
    // A write that does not get through gives up after some rounds, and its counts are lost. Of three at once each gets
    // through: another one's success is behind every round that it loses.
    for _ in 0..3 {
        at_once(stores.clone().into_iter().map(|store| async move { store.refused("lead", &BTreeMap::from([("busy", 1)]), NOW).await.expect("counted") })).await;
    }
    let days = at_once((0..9).map(|n| {
        let store = stores[n % 3].clone();
        async move { insist(|| store.day("lead", 150_000_000, NOW)).await }
    }))
    .await;
    assert_eq!(days.iter().filter(|fits| **fits).count(), 6, "6 times 150 MB fit into 1 GB");
    assert_eq!((&rig.items("DAY#lead")[0].1["bytes"], &rig.items("REFUSED#lead")[0].1["busy"]), (&json!(900_000_000), &json!(9)));
}

const WALKERS: [&str; 4] = ["lead", "vm-1", "vm-2", "vm-3"];
/// So few that directions rest now and then.
const PER_HOUR: u32 = 4;

/// What the table should hold, kept in the simplest way.
#[derive(Default)]
struct Model {
    now: u64,
    /// Each name's entries as they were written; the place is the number less 1.
    entries: BTreeMap<&'static str, Vec<Entry>>,
    start: BTreeMap<&'static str, u64>,
    /// Hour, count and the start of the pause.
    directions: BTreeMap<(&'static str, &'static str), (u64, u32, u64)>,
    /// Every message that is there, by its sender and its place in the walk.
    messages: BTreeMap<(&'static str, u64), Placed>,
    /// The last number that each name's listener got.
    listened: BTreeMap<&'static str, u64>,
    delivered: BTreeSet<(&'static str, String)>,
}

impl Model {
    fn next(&self, name: &str) -> u64 {
        self.entries.get(name).map_or(0, Vec::len) as u64 + 1
    }

    fn start(&self, name: &str) -> u64 {
        self.start.get(name).copied().unwrap_or(1)
    }

    /// The entry as its name sees it now.
    fn seen(&self, name: &str, number: u64) -> Option<Entry> {
        let mut entry = self.entries.get(name)?.get(number.checked_sub(1)? as usize)?.clone();
        if number < self.start(name) || self.now - entry.at >= 30 * DAY_S {
            return None;
        }
        if entry.side == Side::In && !entry.state.is_final() && self.now - entry.at >= 7 * DAY_S {
            (entry.state, entry.since) = (State::Expired, entry.at + 7 * DAY_S);
        }
        Some(entry)
    }

    /// The answer to a send, and what it changes.
    fn send(&mut self, n: u64, from: &'static str, to: &[&'static str], re: Option<u64>, lifted: Option<u64>) -> Result<Placed, NotSent> {
        let mut their_re = None;
        if let Some(re) = re {
            let answered = self.seen(from, re).filter(|_| to.len() == 1).ok_or(NotSent::NoSuchMessage)?;
            their_re = match answered.side {
                Side::Out => answered.to.iter().find(|(name, _)| name == to[0]).map(|(_, number)| *number),
                Side::In if answered.from == to[0] => self.entries[to[0]].iter().find(|e| e.id == answered.id).map(|e| e.number),
                Side::In => None,
            };
            their_re.ok_or(NotSent::NoSuchMessage)?;
        }
        let hour = self.now / 3_600;
        let mut after = Vec::new();
        for name in to {
            let (was_hour, count, paused) = self.directions.get(&(from, *name)).copied().unwrap_or_default();
            let rests = paused > 0 && self.now < paused + 3_600 && lifted.is_none_or(|l| l <= paused);
            if rests {
                return Err(NotSent::Paused { name: name.to_string(), until: paused + 3_600, began: false });
            }
            let count = if paused == 0 && was_hour == hour { count + 1 } else { 1 };
            if count > PER_HOUR {
                self.directions.insert((from, *name), (was_hour, count - 1, self.now));
                return Err(NotSent::Paused { name: name.to_string(), until: self.now + 3_600, began: true });
            }
            after.push(((from, *name), (hour, count, 0)));
        }
        self.directions.extend(after);
        let new = message(from, to, n, self.now);
        let placed = Placed { id: new.id, number: self.next(from), at: self.now, to: to.iter().map(|t| (t.to_string(), self.next(t))).collect() };
        let size = new.body.text.len() as u64;
        let entry = |number, side, to, re| Entry {
            number, side, id: placed.id.clone(), from: from.into(), to, kind: Kind::Text, size, json: size + 2, files: 0, re,
            state: State::Stored, since: self.now, at: self.now, handed: false,
        };
        let mut entries = vec![(from, entry(placed.number, Side::Out, placed.to.clone(), re))];
        for (name, (_, number)) in to.iter().zip(&placed.to) {
            entries.push((*name, entry(*number, Side::In, vec![], their_re.filter(|re| *re >= self.start(name)))));
        }
        for (name, entry) in entries {
            self.entries.entry(name).or_default().push(entry);
        }
        self.messages.insert((from, n), placed.clone());
        Ok(placed)
    }

    fn report(&mut self, name: &'static str, number: u64, state: State) -> Result<(Entry, bool), NotReported> {
        let mut entry = self.seen(name, number).filter(|e| e.side == Side::In).ok_or(NotReported::NoSuchMessage)?;
        if !entry.state.may_become(state) {
            return Err(NotReported::BadState(entry.state));
        }
        let changed = entry.state != state;
        if changed {
            (entry.state, entry.since, entry.handed) = (state, self.now, true);
            self.entries.get_mut(name).expect("there")[number as usize - 1] = entry.clone();
        }
        Ok((entry, changed))
    }

    fn expire(&mut self, name: &'static str, limit: usize) -> Vec<Entry> {
        let (now, start) = (self.now, self.start(name));
        let old = |e: &&mut Entry| e.side == Side::In && !e.state.is_final() && (e.number < start || now - e.at >= 7 * DAY_S);
        let entries = self.entries.entry(name).or_default().iter_mut().filter(old).take(limit);
        entries.map(|e| {
            (e.state, e.since) = (State::Expired, now.min(e.at + 7 * DAY_S));
            e.clone()
        }).collect()
    }
}

/// Weeks of random work, one step after another, by two processes in turns. After each step the table, and what the
/// store says of it, is what the model says.
async fn walk(seed: u64) {
    let rig = Rig::new().await;
    let stores = processes(&rig, 2);
    let mut dice = Dice(seed);
    let mut model = Model { now: NOW, ..Model::default() };
    for step in 0..400 {
        let store = &stores[dice.below(2) as usize];
        let most = dice.one(&[60, 60, 600, 600, 2 * HOUR_S, 12 * HOUR_S, 3 * DAY_S]);
        model.now += dice.below(most);
        let now = model.now;
        let name = dice.one(&WALKERS);
        let number = dice.below(model.next(name)) + 1;
        let what = format!("seed {seed}, step {step}, {name} {number}");
        match dice.below(10) {
            0..=4 => {
                let mut to: Vec<_> = WALKERS.into_iter().filter(|n| *n != name && dice.below(3) == 0).collect();
                if to.is_empty() {
                    to.push(if name == "lead" { "vm-1" } else { "lead" });
                }
                let re = (dice.below(4) == 0).then_some(number);
                let lifted = (dice.below(4) == 0).then(|| now - dice.below(600));
                let lifts = to.iter().filter_map(|t| Some(((name.to_string(), t.to_string()), lifted?))).collect();
                let new = Sending { re, per_hour: PER_HOUR, ..message(name, &to, step, now) };
                assert_eq!(store.send(&new, &lifts).await, model.send(step, name, &to, re, lifted), "{what} to {to:?}, {re:?}, {lifted:?}");
            }
            5 => {
                let Some((&(from, n), placed)) = model.messages.iter().nth(dice.below(step + 1) as usize) else { continue };
                let same = Sending { per_hour: 1, ..message(from, &["vm-1"], n, now) };
                assert_eq!(store.send(&same, &nothing_lifted()).await, Err(NotSent::Before(Before::Same(placed.clone()))), "{what}");
                assert_eq!(store.before(from, &same.client_id, "other").await, Ok(Before::Other), "{what}");
            }
            6 | 7 => {
                let state = dice.one(&[State::Handed, State::Handed, State::WaitingOwner, State::Confirmed, State::Failed]);
                assert_eq!(store.report(name, number, state, now).await, model.report(name, number, state), "{what} {state:?}");
            }
            8 => {
                let limit = dice.below(4) as usize + 1;
                assert_eq!(store.expire(name, limit, now).await, Ok(model.expire(name, limit)), "{what} {limit}");
            }
            _ if dice.below(3) == 0 => {
                model.start.insert(name, model.next(name));
                assert_eq!(store.begin_anew(name, &what, now).await.map(|n| n.start), Ok(model.next(name)), "{what}");
            }
            _ => {}
        }

        check(&rig, &WALKERS);
        let name = dice.one(&WALKERS);
        let number = dice.below(model.next(name)) + 1;
        let entry = model.seen(name, number);
        assert_eq!(store.entry(name, number, now).await, Ok(entry.clone()), "{what}, then {name} {number}");
        if let Some(sent) = entry.filter(|e| e.side == Side::Out) {
            let theirs = store.receivers(&sent, now).await.expect("read");
            let state = |(to, number): &(String, u64)| match model.seen(to, *number) {
                Some(e) => (to.clone(), e.state, e.since),
                // It began anew: what it had ended is as it was, and what waited is over.
                None => {
                    let e = &model.entries[to.as_str()][*number as usize - 1];
                    let over = !e.state.is_final();
                    let (state, since) = if over { (State::Expired, now.min(e.at + 7 * DAY_S)) } else { (e.state, e.since) };
                    (to.clone(), state, since)
                }
            };
            assert_eq!(theirs, sent.to.iter().map(state).collect::<Vec<_>>(), "{what}, then {name} {number}");
        }
        let all: Vec<Entry> = (1..model.next(name)).filter_map(|n| model.seen(name, n)).filter(|e| e.side == Side::In && !e.state.is_final()).collect();
        assert_eq!(store.waiting(name, 0, 1_000, now).await, Ok(Page { entries: all, ..Page::default() }), "{what}, then {name}");
        let last = model.listened.entry(name).or_default();
        for entry in store.waiting(name, *last, 3, now).await.expect("read").entries {
            assert!(entry.number > *last && model.delivered.insert((name, entry.id)), "{what}: delivered twice");
            *last = entry.number;
        }
    }
    assert!(model.messages.len() > 100 && model.delivered.len() > 50, "{} sent, {} delivered", model.messages.len(), model.delivered.len());
}

#[tokio::test(start_paused = true)]
async fn a_random_walk_agrees_with_the_model() {
    time_goes_on();
    at_once([11, 22, 33].map(walk)).await;
}

/// Each call costs money: this says how many there are.
#[tokio::test(start_paused = true)]
async fn what_each_request_costs() {
    let rig = Rig::new().await;
    let store = &rig.store;
    let names: Vec<String> = (1..=20).map(|n| format!("vm-{n}")).collect();
    let twenty: Vec<&str> = names.iter().map(String::as_str).collect();
    sent(store, &message("lead", &twenty, 1, NOW)).await;
    let mut before = rig.calls().len();
    let mut cost = || {
        let calls = rig.calls().split_off(std::mem::replace(&mut before, rig.calls().len()));
        let count = |word: &str| calls.iter().filter(|c| c.starts_with(&format!("Table {word}"))).count();
        assert_eq!(calls.iter().filter(|c| c.contains("eventual")).count(), 0);
        (count("GetItem"), count("Query"), count("PutItem") + count("UpdateItem"), count("TransactWriteItems"))
    };
    sent(store, &message("lead", &["vm-1"], 2, NOW)).await;
    assert_eq!(cost(), (4, 0, 1, 1), "a send: the client id, both names, the direction; the body, the transaction");
    sent(store, &Sending { re: Some(2), ..message("lead", &["vm-1"], 3, NOW) }).await;
    assert_eq!(cost(), (5, 0, 1, 1), "and the message that it answers");
    sent(store, &message("lead", &twenty, 4, NOW)).await;
    assert_eq!(cost(), (42, 0, 1, 1), "to twenty");
    store.may_send("id-lead-5", "lead", &names, 60, &nothing_lifted(), NOW).await.expect("read");
    assert_eq!(cost(), (20, 0, 0, 0));
    store.waiting("vm-1", 2, 1, NOW).await.expect("read");
    assert_eq!(cost(), (1, 1, 0, 0), "the next one for a listener");
    store.waiting("vm-1", 4, 1, NOW).await.expect("read");
    assert_eq!(cost(), (1, 0, 0, 0), "and when there is none");
    let sent = store.entry("lead", 4, NOW).await.expect("read").expect("there");
    assert_eq!(cost(), (2, 0, 0, 0));
    store.body(&sent.id, NOW).await.expect("read");
    assert_eq!(cost(), (1, 0, 0, 0));
    store.report("vm-1", 1, State::Handed, NOW).await.expect("reported");
    assert_eq!(cost(), (2, 0, 1, 0));
    store.report("vm-1", 1, State::Confirmed, NOW).await.expect("reported");
    assert_eq!(cost(), (3, 0, 0, 1), "an end is a transaction with the direction");
    store.receivers(&sent, NOW).await.expect("read");
    assert_eq!(cost(), (40, 0, 0, 0), "those where it waits still: their names too");
    store.expire("vm-1", 9, NOW).await.expect("swept");
    assert_eq!(cost(), (1, 1, 1, 0));
    store.expire("vm-9", 9, NOW).await.expect("swept");
    assert_eq!(cost(), (1, 1, 0, 0), "one waits still, so low stays");
}
