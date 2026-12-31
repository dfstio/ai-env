//! The service with the real store and the real client, against the stand-ins of S3 and DynamoDB. The face is not here: the
//! tests ask [`Work`] as the face does.
use super::*;

use std::collections::BTreeMap;
use std::time::SystemTime;

use ai_env_messenger::limits::{FILE_BYTES_PER_DAY, PAUSE_S, TEXT_MAX, TICK_S, TOKEN_TTL_S, WAITING_MAX};
use ai_env_messenger::token::{audience, signing_input, Claims};
use ai_env_messenger::wire::{Event, Kind};
use ai_env_worker::agent_jwt::RingKey;
use ai_env_worker::agent_lists::{Revoked, RevokedEntry};
use bytes::Bytes;

use super::super::aws;
use super::super::face::Lines;
use super::super::hub::LISTENERS_MAX;
use crate::lists::{AgentKey, AgentRevoked};
use crate::serve::Clock;
use crate::test_aws::{Cloud, Service as Of, Trouble, BUCKET, REGION, TABLE};

/// The header of a messenger token, as every one begins; made here, so that no text of this file looks like one.
fn token_head() -> String {
    signing_input(&"k".repeat(43), &claims("vm-1", &["lead"], NOW)).expect("claims")
}

fn scan_in(text: &[u8], cut: usize) -> Option<&'static str> {
    let mut scan = FileScan::new();
    text.chunks(cut).find_map(|piece| scan.piece(piece)).or_else(|| scan.finish())
}

#[test]
fn a_token_in_a_file_is_found_wherever_the_pieces_are_cut() {
    let token = token_head();
    // As a terminal breaks it, and as a JSON text holds that.
    let lines: Vec<&str> = (0..token.len()).step_by(40).map(|at| &token[at..token.len().min(at + 40)]).collect();
    for (what, broken) in [("whole", token.clone()), ("in lines", lines.join("\r\n   ")), ("in JSON", lines.join("\\n"))] {
        let text = format!("{}{broken}{}", "é word\n".repeat(9_000), " word".repeat(9_000));
        for cut in [1, 7, 63, 1_000, 65_536] {
            // One sign a piece is slow in a debug build: only around the token.
            let from = if cut < 1_000 { 9_000 * 8 - 600 } else { 0 };
            let upto = if cut < 1_000 { from + 2_000 } else { text.len() };
            assert_eq!(scan_in(&text.as_bytes()[from..upto], cut), Some("a messenger token"), "{what}, {cut}");
        }
    }
    let half = &token[..60];
    assert_eq!(scan_in(format!("{half} {}", "x".repeat(2_000)).as_bytes(), 100), None);
}

/// What one name holds of the room, for bodies and answers together, leaves enough for the largest request of another.
#[tokio::test(start_paused = true)]
async fn a_name_has_a_part_of_the_room() {
    let rig = Rig::new().await;
    let (token, vm) = (rig.token("lead", &["vm-1"], NOW), rig.caller("vm-1", &["lead"]).await);
    let lead = rig.service.admit(token.clone(), Route::Send).await.expect("a good token");
    assert_eq!(rig.send(&vm, &new(&["lead"], &"x".repeat(50_000))).await, Ok(1));
    let largest = 3 * ai_env_messenger::limits::BODY_MAX;
    let slow = lead.room.take(largest, Duration::ZERO).await.expect("a body that comes slowly");
    let also = rig.service.admit(token, Route::Message(1)).await.expect("the same one");
    assert_eq!(code(rig.ask(&also, Route::Message(1), Value::Null).await), Some(Code::Busy), "each request of the name is in its part");
    let other = vm.room.take(largest, Duration::ZERO).await.expect("the largest one of another name");
    drop((slow, other));
    assert!(rig.ask(&lead, Route::Message(1), Value::Null).await.is_ok());
    let free = lead.room.free();
    assert!(free >= message_place(u64::MAX) && 2 * free <= rig.service.0.room.free());
}

#[tokio::test]
async fn work_that_panics_ends_alone_and_no_more_than_two_run_at_once() {
    let cpu = Cpu(Arc::new(Semaphore::new(CPU_WORK)));
    assert_eq!(cpu.run(|| if CPU_WORK > 0 { panic!("on purpose") }).await, None);
    let (now, most) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let all: Vec<_> = (0..12)
        .map(|_| {
            let (cpu, now, most) = (cpu.clone(), Arc::clone(&now), Arc::clone(&most));
            tokio::spawn(async move {
                cpu.run(move || {
                    most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    now.fetch_sub(1, Ordering::SeqCst);
                })
                .await
            })
        })
        .collect();
    for one in all {
        assert_eq!(one.await.expect("no panic"), Some(()));
    }
    assert_eq!(most.load(Ordering::SeqCst), CPU_WORK as u64);
    // A caller that went away leaves its work's place to the work until that has ended.
    let long = tokio::spawn({
        let cpu = cpu.clone();
        async move { cpu.run(|| std::thread::sleep(Duration::from_millis(200))).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    long.abort();
    let _ = long.await;
    assert_eq!(cpu.0.available_permits(), CPU_WORK - 1);
}

/// When the tests begin, unix seconds: 08:00 UTC of some day.
const NOW: u64 = 1_800_000_000;
const KEY: &str = "the-key";

fn claims(name: &str, to: &[&str], iat: u64) -> Claims {
    let mut to: Vec<String> = to.iter().map(|n| n.to_string()).collect();
    to.sort();
    let jti = uuid::Uuid::now_v7().to_string();
    Claims { iss: "mac".into(), sub: name.into(), aud: audience("relay-test"), iat, exp: iat + TOKEN_TTL_S, ttl: TOKEN_TTL_S, jti, per_hour: 60, to }
}

impl Drop for Rig {
    /// Why a call was refused is what a failing test needs first.
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("refused by the stand-ins: {:#?}", self.cloud.refused());
        }
    }
}

/// Lets the tests' stopped clock go on, a quarter of a second at a time, but only while nothing happens. Left alone, tokio
/// moves it whenever a call is on its way over the loopback, and then every time limit of a call has passed.
fn run_clock(cpu: Cpu) {
    let (tick, mut ticks) = tokio::sync::mpsc::unbounded_channel();
    // While this thread runs, tokio does not touch the clock.
    tokio::task::spawn_blocking(move || {
        while tick.send(()).is_ok() {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    tokio::spawn(async move {
        let metrics = tokio::runtime::Handle::current().metrics();
        let (mut busy, mut quiet) = (Duration::ZERO, 0);
        while ticks.recv().await.is_some() {
            while ticks.try_recv().is_ok() {}
            let now = metrics.worker_total_busy_duration(0);
            let still = now - busy < Duration::from_micros(200) && cpu.0.available_permits() == CPU_WORK;
            (busy, quiet) = (now, if still { quiet + 1 } else { 0 });
            if quiet > 5 {
                tokio::time::advance(Duration::from_millis(250)).await;
            }
        }
    });
}

/// The relay around the messenger. Its clock is tokio's, which the tests stop and move.
struct TestHouse {
    began: Instant,
    keys: Mutex<Option<(Arc<AgentKey>, Arc<AgentRevoked>)>>,
}

impl Clock for TestHouse {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(NOW) + self.began.elapsed()
    }
}

impl House for TestHouse {
    fn tls(&self) -> Option<Arc<rustls::ServerConfig>> {
        None
    }
    fn keys(&self) -> Option<(Arc<AgentKey>, Arc<AgentRevoked>)> {
        lock(&self.keys).clone()
    }
    fn relay_id(&self) -> &str {
        "relay-test"
    }
    fn now(&self) -> SystemTime {
        Clock::now(self)
    }
}

struct Rig {
    cloud: Cloud,
    aws: Aws,
    house: Arc<TestHouse>,
    service: Service,
    dir: tempfile::TempDir,
    minder: tokio::task::JoinHandle<()>,
}

/// New keys for an hour.
fn renew(cloud: &Cloud, aws: &Aws, file: &std::path::Path) {
    std::fs::write(file, cloud.keys_file(3_600)).expect("the file");
    aws.refresh().expect("keys");
}

impl Rig {
    /// Switched on, and polled once.
    async fn new() -> Rig {
        Rig::with_lines(2 * 1_048_576).await
    }

    async fn with_lines(lines: usize) -> Rig {
        let cloud = Cloud::start().await;
        cloud.set_now(NOW);
        cloud.put("CONTROL", "SWITCH", json!({"on": true, "at": NOW - 10}));
        let dir = tempfile::tempdir().expect("a folder");
        let public = crate::test_keys::test_mldsa_key(20).public_key().clone();
        let ring = vec![RingKey { iss: "mac".into(), kid: KEY.into(), key: public, not_after: NOW * 2, allow: None, restricted: vec![] }];
        let keys = (Arc::new(AgentKey { entries: vec![], ring }), Arc::new(AgentRevoked::default()));
        let house = Arc::new(TestHouse { began: Instant::now(), keys: Mutex::new(Some(keys)) });
        let place = aws::Place { region: REGION.into(), table: TABLE.into(), bucket: BUCKET.into(), file: dir.path().join("aws.json") };
        let aws = Aws::trusting(place, Arc::clone(&house) as Arc<dyn Clock>, cloud.roots(), cloud.port()).expect("a client");
        renew(&cloud, &aws, &dir.path().join("aws.json"));
        let service = Rig::start(&house, &aws, &dir, lines);
        run_clock(service.0.cpu.clone());
        let minder = Rig::mind(&service, &cloud, &aws, &dir);
        let rig = Rig { cloud, aws, house, service, dir, minder };
        rig.service.poll_control().await.expect("the owner's entries");
        assert_eq!(rig.service.open(), Ok(()));
        rig
    }

    fn start(house: &Arc<TestHouse>, aws: &Aws, dir: &tempfile::TempDir, lines: usize) -> Service {
        let log = Log::open(&dir.path().join("messenger.log")).expect("a log");
        Service::new(Arc::clone(house) as Arc<dyn House>, aws.clone(), log, Room::new(3 * 1_048_576), Room::new(lines))
    }

    /// What the relay does every 10 s.
    fn mind(service: &Service, cloud: &Cloud, aws: &Aws, dir: &tempfile::TempDir) -> tokio::task::JoinHandle<()> {
        let (service, cloud, aws, file) = (service.clone(), cloud.clone(), aws.clone(), dir.path().join("aws.json"));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                cloud.set_now(service.now());
                renew(&cloud, &aws, &file);
                let _ = service.poll_control().await;
            }
        })
    }

    /// A restart of the relay: the stores stay, the memory is gone.
    async fn restart(&mut self) {
        self.minder.abort();
        self.service = Rig::start(&self.house, &self.aws, &self.dir, 2 * 1_048_576);
        self.minder = Rig::mind(&self.service, &self.cloud, &self.aws, &self.dir);
        self.service.poll_control().await.expect("the owner's entries");
    }

    fn now(&self) -> u64 {
        self.service.now()
    }

    /// Moves every clock, renews the keys and polls.
    async fn pass(&self, seconds: u64) {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        self.cloud.set_now(self.now());
        renew(&self.cloud, &self.aws, &self.dir.path().join("aws.json"));
        self.service.poll_control().await.expect("the owner's entries");
    }

    fn token(&self, name: &str, to: &[&str], iat: u64) -> Verified {
        Verified { claims: claims(name, to, iat), kid: KEY.into() }
    }

    async fn caller(&self, name: &str, to: &[&str]) -> Caller {
        self.service.admit(self.token(name, to, NOW), Route::Present).await.expect("a good token")
    }

    async fn ask(&self, caller: &Caller, route: Route, body: Value) -> Result<Value, Refused> {
        let held = self.held(caller, &body).await;
        self.service.answer(caller, route, held).await.map(|answer| serde_json::from_slice(&answer.bytes).expect("json"))
    }

    /// A body with its place, as the face gives it.
    async fn held(&self, caller: &Caller, body: &Value) -> Held {
        let bytes = if body.is_null() { Bytes::new() } else { Bytes::from(body.to_string()) };
        let place = caller.room.take(3 * bytes.len(), Duration::from_secs(5)).await;
        Held { bytes, place }
    }

    async fn send(&self, from: &Caller, new: &NewMessage) -> Result<u64, Refused> {
        let sent = self.ask(from, Route::Send, serde_json::to_value(new).expect("json")).await?;
        assert_eq!(sent["expires_at"].as_u64(), sent["stored_at"].as_u64().map(|at| at + WAIT_S));
        Ok(sent["number"].as_u64().expect("a number"))
    }

    async fn listen(&self, caller: &Caller) -> Ears {
        let mut ears = Ears(self.service.listen(caller).await.expect("a place"));
        assert!(matches!(ears.next().await, Event::Hello { name, .. } if name == caller.name));
        ears
    }

    /// Uploads `bytes` as an agent does, and gives the upload's id.
    async fn upload(&self, caller: &Caller, name: &str, bytes: &[u8]) -> String {
        let file = json!({"name": name, "size": bytes.len(), "sha256": hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes))});
        let answer = self.ask(caller, Route::Files, json!({"files": [file]})).await.expect("a link");
        let up: Uploads = serde_json::from_value(answer).expect("uploads");
        let (status, _, body) = self.cloud.follow("PUT", &up.uploads[0].url, &up.uploads[0].headers, bytes).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        up.uploads[0].upload.clone()
    }

    /// The names in S3 without the ids: what the record of `id` holds.
    fn record_of(&self, id: &str) -> Vec<String> {
        let place = format!("record/{id}/");
        self.cloud.objects(&place).iter().map(|key| key[place.len()..].to_string()).collect()
    }

    /// Waits until the record's queue is empty.
    async fn recorded(&self) {
        assert!(self.service.0.record.drain(Duration::from_secs(900)).await, "the queue");
    }

    /// The whole log, once its writer has written all that it was given: it is a thread, so this takes real time.
    fn log_text(&self) -> String {
        let mark = uuid::Uuid::now_v7().to_string();
        self.service.log("mark", json!({"id": mark}));
        for _ in 0..2_000 {
            let text = ["messenger.log.1", "messenger.log"].map(|file| std::fs::read_to_string(self.dir.path().join(file)).unwrap_or_default()).concat();
            if text.contains(&mark) {
                return text;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("the log's writer does not come to an end");
    }

    fn log(&self, ev: &str) -> Vec<Value> {
        self.log_text().lines().map(|line| serde_json::from_str::<Value>(line).expect("json")).filter(|line| line["ev"] == ev).collect()
    }

    /// What `record/other` holds of `ev`.
    fn others(&self, ev: &str) -> Vec<Value> {
        let all = self.cloud.objects("record/other/").into_iter().filter_map(|key| self.cloud.object(&key));
        all.map(|bytes| serde_json::from_slice::<Value>(&bytes).expect("json")).filter(|what| what["ev"] == ev).collect()
    }

    /// The numbers and states of what `name` received, as the table has them.
    fn states(&self, name: &str) -> Vec<(u64, String)> {
        let items = self.cloud.items(&format!("BOX#{name}"));
        let received = items.iter().filter(|(_, item)| item["dir"] == "in");
        received.map(|(sk, item)| (sk[2..].parse().expect("a number"), item["state"].as_str().expect("a state").to_string())).collect()
    }
}

/// A listener as a test reads it.
struct Ears(Listener);

impl Ears {
    async fn next(&mut self) -> Event {
        let line = self.0.next().await.expect("a line");
        assert_eq!(line.bytes.iter().filter(|b| **b == b'\n').count(), 1, "one line");
        serde_json::from_slice(&line.bytes).expect("an event")
    }

    /// The next line but ticks, within twenty minutes.
    async fn event(&mut self) -> Event {
        for _ in 0..60 {
            match self.next().await {
                Event::Tick => {}
                other => return other,
            }
        }
        panic!("nothing but ticks");
    }

    async fn message(&mut self) -> (u64, bool, String) {
        match self.event().await {
            Event::Message(d) => (d.number, d.again, d.text),
            other => panic!("{other:?}"),
        }
    }

    /// Nothing but ticks for a minute.
    async fn quiet(&mut self) {
        let heard = tokio::time::timeout(Duration::from_secs(61), self.event()).await;
        assert!(heard.is_err(), "{heard:?}");
    }
}

fn new(to: &[&str], text: &str) -> NewMessage {
    let to = to.iter().map(|n| n.to_string()).collect();
    NewMessage { id: uuid::Uuid::now_v7().to_string(), to, kind: Kind::Text, text: text.into(), reply_to: None, files: vec![] }
}

fn code<T>(result: Result<T, Refused>) -> Option<Code> {
    result.err().map(|refused| refused.code)
}

/// A line that gives a password a value, drawn here.
fn password_line() -> String {
    format!("DB_PASSWORD={}", hex::encode(uuid::Uuid::now_v7().as_bytes()))
}

#[tokio::test(start_paused = true)]
async fn a_message_goes_from_one_agent_to_another_and_all_three_records_have_it() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let mut ears = rig.listen(&vm).await;
    // Another message first, so that the two sides have different numbers.
    assert_eq!(rig.send(&lead, &new(&["vm-1"], "first")).await, Ok(1));
    assert_eq!(ears.message().await, (1, false, "first".into()));
    assert_eq!(rig.send(&vm, &new(&["lead"], "mine")).await, Ok(2));
    let answer = NewMessage { reply_to: Some(1), ..new(&["lead"], "an answer\n") };
    assert_eq!(rig.send(&vm, &answer).await, Ok(3));

    let got = rig.ask(&lead, Route::Message(3), Value::Null).await.expect("the answer");
    assert_eq!((&got["from"], &got["text"], &got["reply_to"], &got["state"], &got["again"]), (&json!("vm-1"), &json!("an answer\n"), &json!(1), &json!("stored"), &json!(false)));
    assert_eq!(got.get("to"), None, "a receiver does not learn who else got it");
    let own = rig.ask(&vm, Route::Message(3), Value::Null).await.expect("its own");
    assert_eq!((&own["to"], own.get("state")), (&json!(["lead"]), None));

    for (state, now) in [("handed", 5), ("waiting_owner", 5), ("confirmed", 5)] {
        rig.pass(now).await;
        assert_eq!(rig.ask(&lead, Route::Report(3), json!({"state": state})).await, Ok(json!({"state": state})));
        let status = rig.ask(&vm, Route::Status(3), Value::Null).await.expect("a status");
        assert_eq!(status["receivers"], json!([{"name": "lead", "state": state, "since": rig.now()}]));
    }
    rig.recorded().await;
    let id = record::message_id("vm-1", &answer.id);
    let mut steps = rig.record_of(&id);
    steps.sort_by_key(|step| step.split('-').nth_back(1).map(str::to_string));
    let at = |after: u64, word: &str| format!("{}-{word}.json", NOW + after);
    let theirs = [at(5, "handed"), at(10, "waiting_owner"), at(15, "confirmed")].map(|step| format!("step-lead-3-{step}"));
    assert_eq!(steps[..2], ["message.json".to_string(), format!("step-vm-1-3-{}", at(0, "stored"))]);
    assert_eq!(steps[2..], theirs);
    let line = rig.log("message").into_iter().find(|line| line["id"] == id.as_str()).expect("a line");
    assert_eq!((&line["text"], &line["number"], &line["to"]), (&json!("an answer\n"), &json!(3), &json!([{"name": "lead", "number": 3}])));
    assert_eq!(rig.log("step").iter().map(|line| line["state"].as_str().expect("a state")).collect::<Vec<_>>(), ["handed", "waiting_owner", "confirmed"]);
    assert_eq!(rig.cloud.refused(), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn a_name_outside_the_list_is_refused_before_it_is_looked_up() {
    let rig = Rig::new().await;
    let vm = rig.caller("vm-1", &["lead"]).await;
    let before = rig.cloud.calls().len();
    // Somebody has this name or nobody: the same.
    for to in [&["gemini-1"][..], &["lead", "gemini-1"]] {
        let refused = rig.send(&vm, &new(to, "hello")).await.expect_err("not in the list");
        assert_eq!((refused.code, refused.name.clone(), refused.until), (Code::NotAllowed, None, None));
        assert!(!refused.text.contains("gemini"), "{refused:?}");
    }
    let calls = rig.cloud.calls().split_off(before);
    assert!(calls.len() == 2 && calls.iter().all(|call| call.contains("GetItem SEND#vm-1")), "its own ids and nothing else: {calls:?}");
    let before = before + calls.len();
    // A form that is wrong comes first, and says nothing of what it held.
    let no_id = NewMessage { id: "x".into(), ..new(&["lead"], "a") };
    for body in [json!({"id": "x"}), json!({"later": password_line()}), serde_json::to_value(no_id).expect("json")] {
        let refused = rig.ask(&vm, Route::Send, body).await.expect_err("no form");
        assert_eq!((refused.code, refused.text.contains("PASSWORD")), (Code::BadRequest, false));
    }
    let big = NewMessage { text: "x".repeat(TEXT_MAX + 1), ..new(&["lead"], "") };
    assert_eq!(code(rig.send(&vm, &big).await), Some(Code::TooLarge));
    assert_eq!(rig.cloud.calls().len(), before, "no call");
}

/// The answer was lost, and the next token has a shorter list: the message is stored, and its sender must hear that.
#[tokio::test(start_paused = true)]
async fn a_retry_gets_its_first_answer_also_with_a_shorter_list() {
    let rig = Rig::new().await;
    let message = new(&["lead", "vm-2"], "hello");
    assert_eq!(rig.send(&rig.caller("vm-1", &["lead", "vm-2"]).await, &message).await, Ok(1));
    let shorter = rig.service.admit(rig.token("vm-1", &["lead"], NOW + 1), Route::Present).await.expect("a newer token");
    assert_eq!(rig.send(&shorter, &message).await, Ok(1));
    assert_eq!(code(rig.send(&shorter, &new(&["lead", "vm-2"], "hello")).await), Some(Code::NotAllowed));
}

#[tokio::test(start_paused = true)]
async fn a_text_with_a_secret_is_refused_and_kept_nowhere() {
    let rig = Rig::new().await;
    let vm = rig.caller("vm-1", &["lead"]).await;
    let secret = password_line();
    for text in [secret.clone(), format!("look:\n{}", token_head())] {
        let refused = rig.send(&vm, &new(&["lead"], &text)).await.expect_err("a secret");
        assert_eq!(refused.code, Code::SecretFound);
        assert!(!refused.text.contains(&text[12..]), "{refused:?}");
    }
    let named = json!({"files": [{"name": secret, "size": 1, "sha256": "0a".repeat(32)}]});
    assert_eq!(code(rig.ask(&vm, Route::Files, named).await), Some(Code::SecretFound));
    rig.service.flush().await;
    rig.pass(3_600).await;
    rig.service.flush().await;
    rig.recorded().await;
    let counted = rig.cloud.items("REFUSED#vm-1");
    assert_eq!((counted.len(), &counted[0].1["secret_found"]), (1, &json!(3)));
    let hour = rig.others("refused");
    assert_eq!((hour.len(), &hour[0]["counts"]), (1, &json!({"vm-1": {"secret_found": 3}})));
    assert_eq!(rig.log("refused").len(), 1);
    // Nowhere: not in the bucket, the table, the log, not even under a hash.
    assert!(rig.cloud.objects("").iter().all(|key| key.starts_with("record/other/")), "{:?}", rig.cloud.objects(""));
    assert_eq!((rig.cloud.items("SEND#vm-1").len(), rig.cloud.items("BOX#vm-1").len(), rig.cloud.items("BOX#lead").len()), (0, 0, 0));
    assert!(!rig.log_text().contains(&secret[12..]));
}

/// Whatever fails on the way of a message: the sender gets an answer, the same request again gets the first number, and the
/// receiver has the message once.
#[tokio::test(start_paused = true)]
async fn a_send_can_be_repeated_after_any_fault() {
    let s500 = Trouble::Status(500, "InternalError");
    let t500 = Trouble::Status(500, "InternalServerError");
    let mut cases = Vec::new();
    for what in ["GetItem SEND#", "GetItem PAIR#", "GetItem NAMES/", "PutItem MSG#", "TransactWriteItems"] {
        let once = [t500.clone(), Trouble::Lost, Trouble::Garbage].map(|trouble| (trouble, 1));
        let to_the_end = [t500.clone(), Trouble::Lost, Trouble::HangUp, Trouble::Throttle, Trouble::Cut].map(|trouble| (trouble, 3));
        for (trouble, times) in once.into_iter().chain(to_the_end) {
            cases.push((Of::Table, what, trouble, times));
        }
    }
    cases.push((Of::Table, "TransactWriteItems", Trouble::Conflict, 4));
    cases.push((Of::Table, "TransactWriteItems", Trouble::Conflict, 40));
    for what in ["message.json", "-stored.json"] {
        for (trouble, times) in [(s500.clone(), 1), (s500.clone(), 3), (Trouble::Lost, 1), (Trouble::Lost, 3), (Trouble::HangUp, 3), (Trouble::Throttle, 3)] {
            cases.push((Of::S3, what, trouble, times));
        }
    }
    let rig = Rig::new().await;
    let mut lead = rig.caller("lead", &["vm-1"]).await;
    lead.per_hour = 3_600;
    let vm = rig.caller("vm-1", &["lead"]).await;
    let mut ears = rig.listen(&vm).await;
    let (mut failed, mut expected) = (0, 0);
    for (of, what, trouble, times) in cases {
        let case = format!("{what} {trouble:?} {times}");
        expected += 1;
        let message = new(&["vm-1"], &case);
        rig.cloud.trouble(of, what, trouble, times);
        let first = rig.send(&lead, &message).await;
        if let Err(refused) = &first {
            failed += 1;
            assert!(matches!(refused.code, Code::StoreFault | Code::Busy), "{case}: {refused:?}");
        }
        // What is left of the trouble meets the repeats.
        let mut again = rig.send(&lead, &message).await;
        for _ in 0..20 {
            if again.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            again = rig.send(&lead, &message).await;
        }
        assert_eq!(again, Ok(expected), "{case}");
        assert!(first.is_err() || first == again, "{case}: {first:?}");
        assert_eq!(ears.message().await, (expected, false, case.clone()));
        let done = rig.ask(&vm, Route::Report(expected), json!({"state": "confirmed"})).await;
        assert_eq!(done, Ok(json!({"state": "confirmed"})), "{case}");
        rig.recorded().await;
        let id = record::message_id("lead", &message.id);
        let steps = rig.cloud.objects(&format!("record/{id}/"));
        assert_eq!(steps.len(), 3, "{case}: message, stored, confirmed: {steps:?}");
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    assert!(failed > 10, "the troubles hit: {failed}");
    assert_eq!((rig.states("vm-1").len() as u64, rig.service.numbers().lost), (expected, 0));
    ears.quiet().await;
}

/// The bytes that a report could lose: the table has the new state, the bucket not yet.
#[tokio::test(start_paused = true)]
async fn a_report_can_be_repeated_after_any_fault() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let t500 = Trouble::Status(500, "InternalServerError");
    let cases = [
        (Of::Table, "GetItem BOX#vm-1", t500.clone(), 3),
        (Of::Table, "UpdateItem BOX#vm-1", t500, 20),
        (Of::Table, "UpdateItem BOX#vm-1", Trouble::Lost, 20),
        (Of::S3, "-handed.json", Trouble::Status(500, "InternalError"), 3),
        (Of::S3, "-handed.json", Trouble::Lost, 3),
    ];
    let mut failed = 0;
    for (number, (of, what, trouble, times)) in (1..).zip(cases) {
        assert_eq!(rig.send(&lead, &new(&["vm-1"], "x")).await, Ok(number));
        rig.cloud.trouble(of, what, trouble.clone(), times);
        let mut at = Vec::new();
        for _ in 0..10 {
            rig.pass(3).await;
            let done = rig.ask(&vm, Route::Report(number), json!({"state": "handed"})).await;
            at.push(code(done));
            if at.last() == Some(&None) {
                break;
            }
        }
        assert!(at.iter().all(|code| matches!(code, None | Some(Code::StoreFault))) && at.last() == Some(&None), "{what} {trouble:?}: {at:?}");
        failed += u32::from(at.len() > 1);
        // One step, though it was reported at two times.
        assert_eq!(rig.ask(&vm, Route::Report(number), json!({"state": "handed"})).await, Ok(json!({"state": "handed"})));
        let steps: Vec<String> = rig.cloud.objects("record/").into_iter().filter(|key| key.contains(&format!("step-vm-1-{number}-"))).collect();
        assert_eq!(steps.len(), 1, "{what} {trouble:?}: {steps:?}");
        assert_eq!(rig.log("step").iter().filter(|line| line["number"] == number).count(), 1, "{what} {trouble:?}");
    }
    assert!(failed >= 3, "the troubles hit: {failed}");
    // States that nobody may report, and numbers that are not its own.
    assert_eq!(rig.ask(&vm, Route::Report(1), json!({"state": "confirmed"})).await, Ok(json!({"state": "confirmed"})));
    let cases = [
        (&vm, 1, "handed", Code::BadState),
        (&vm, 2, "stored", Code::BadState),
        (&vm, 2, "expired", Code::BadState),
        (&vm, 2, "later", Code::BadRequest),
        (&vm, 99, "handed", Code::NoSuchMessage),
        (&lead, 2, "handed", Code::NoSuchMessage),
    ];
    for (caller, number, state, expected) in cases {
        assert_eq!(code(rig.ask(caller, Route::Report(number), json!({"state": state})).await), Some(expected), "{number} {state}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_id_with_another_content_is_refused_also_when_only_the_bucket_knows_it() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1", "vm-2"]).await;
    let first = new(&["vm-1"], "one");
    assert_eq!(rig.send(&lead, &first).await, Ok(1));
    assert_eq!(code(rig.send(&lead, &NewMessage { text: "two".into(), ..first.clone() }).await), Some(Code::IdReused));
    // The table did not take this one, the bucket did.
    let half = new(&["vm-1"], "one");
    rig.cloud.trouble(Of::Table, "TransactWriteItems", Trouble::HangUp, 20);
    assert_eq!(code(rig.send(&lead, &half).await), Some(Code::StoreFault));
    assert!(rig.cloud.object(&format!("record/{}/message.json", record::message_id("lead", &half.id))).is_some());
    assert_eq!(code(rig.send(&lead, &NewMessage { to: vec!["vm-2".into()], ..half }).await), Some(Code::IdReused));
    // The same id of another name is another message.
    let vm = rig.caller("vm-2", &["vm-1"]).await;
    assert_eq!(rig.send(&vm, &first).await, Ok(1));
}

#[tokio::test(start_paused = true)]
async fn of_several_receivers_all_get_it_or_none() {
    let rig = Rig::new().await;
    let mut lead = rig.caller("lead", &["vm-1", "vm-2"]).await;
    lead.per_hour = 3_600;
    for _ in 0..WAITING_MAX {
        rig.send(&lead, &new(&["vm-2"], "fill")).await.expect("a place");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let (objects, calls) = (rig.cloud.objects("record/").len(), rig.cloud.calls().len());
    let both = new(&["vm-1", "vm-2"], "both");
    let refused = rig.send(&lead, &both).await.expect_err("full");
    assert_eq!((refused.code, refused.name.as_deref()), (Code::InboxFull, Some("vm-2")));
    assert_eq!((rig.states("vm-1").len(), rig.cloud.objects("record/").len()), (0, objects), "nothing was sent, and nothing written");
    // "Query" is the look at the owner's entries.
    assert!(rig.cloud.calls()[calls..].iter().all(|call| call.starts_with("Table GetItem") || call == "Table Query"), "{:?}", &rig.cloud.calls()[calls..]);
    // One is taken, and the same request goes through.
    let vm = rig.caller("vm-2", &["lead"]).await;
    rig.ask(&vm, Route::Report(1), json!({"state": "confirmed"})).await.expect("reported");
    assert_eq!(rig.send(&lead, &both).await, Ok(u64::from(WAITING_MAX) + 1));
    assert_eq!((rig.states("vm-1").len(), rig.states("vm-2").len()), (1, WAITING_MAX as usize + 1));
}

#[tokio::test(start_paused = true)]
async fn a_direction_rests_after_too_many_messages_and_both_sides_hear_it_once() {
    let rig = Rig::new().await;
    let mut lead = rig.caller("lead", &["vm-1"]).await;
    lead.per_hour = 2;
    let vm = rig.caller("vm-1", &["lead"]).await;
    let (mut theirs, mut ours) = (rig.listen(&vm).await, rig.listen(&lead).await);
    for number in 1..=2 {
        assert_eq!(rig.send(&lead, &new(&["vm-1"], "x")).await, Ok(number));
        assert_eq!(theirs.message().await.0, number);
    }
    let until = NOW + PAUSE_S;
    for _ in 0..3 {
        let refused = rig.send(&lead, &new(&["vm-1"], "x")).await.expect_err("too many");
        assert_eq!((refused.code, refused.name.as_deref(), refused.until), (Code::Paused, Some("vm-1"), Some(until)));
    }
    let paused = Event::Paused { from: "lead".into(), to: "vm-1".into(), until };
    assert_eq!((theirs.event().await, ours.event().await), (paused.clone(), paused));
    rig.recorded().await;
    assert_eq!((rig.log("paused").len(), rig.others("paused")), (1, vec![json!({"ev": "paused", "at": NOW, "from": "lead", "to": "vm-1", "until": until})]));
    // The other direction goes on, and the owner lifts the pause.
    assert_eq!(rig.send(&vm, &new(&["lead"], "stop")).await, Ok(3));
    assert_eq!(ours.message().await.2, "stop");
    rig.cloud.put("CONTROL", "PAUSE#lead#vm-1", json!({"lifted": NOW + 1}));
    rig.pass(10).await;
    assert_eq!(rig.send(&lead, &new(&["vm-1"], "x")).await, Ok(4));
    theirs.message().await;
    theirs.quiet().await;
}

#[tokio::test(start_paused = true)]
async fn a_listener_gets_what_was_handed_then_what_waits_then_what_comes() {
    let rig = Rig::new().await;
    let (mut lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    lead.per_hour = 3_600;
    for n in 1..=30 {
        assert_eq!(rig.send(&lead, &new(&["vm-1"], &n.to_string())).await, Ok(n));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    for (n, state) in [(2, "handed"), (5, "confirmed"), (17, "handed"), (18, "handed"), (18, "waiting_owner"), (19, "failed")] {
        rig.ask(&vm, Route::Report(n), json!({"state": state})).await.expect("reported");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let mut ears = rig.listen(&vm).await;
    let mut heard = Vec::new();
    for _ in 0..28 {
        let (n, again, text) = ears.message().await;
        assert_eq!(text, n.to_string());
        heard.push((n, again));
    }
    let waiting = (1..=30).filter(|n| ![2, 5, 17, 18, 19].contains(n)).map(|n| (n, false));
    assert_eq!(heard, [(2, true), (17, true), (18, true)].into_iter().chain(waiting).collect::<Vec<_>>());
    ears.quiet().await;
    // New ones, and none twice whatever is reported in the meantime.
    assert_eq!(rig.send(&lead, &new(&["vm-1"], "31")).await, Ok(31));
    rig.ask(&vm, Route::Report(30), json!({"state": "handed"})).await.expect("reported");
    assert_eq!(ears.message().await.0, 31);
    rig.ask(&vm, Route::Report(31), json!({"state": "handed"})).await.expect("reported");
    rig.service.0.hub.news("vm-1");
    rig.service.0.hub.owner_changed();
    ears.quiet().await;
    // The next connection gets again what did not come to its end, and what was not reported at all.
    let mut next = rig.listen(&vm).await;
    let mut heard = Vec::new();
    for _ in 0..29 {
        let (n, again, _) = next.message().await;
        heard.push((n, again));
    }
    assert_eq!(heard[..5], [(2, true), (17, true), (18, true), (30, true), (31, true)]);
    assert!(heard[5..].iter().all(|(_, again)| !again));
    assert_eq!(ears.event().await, Event::Bye { code: Code::Elsewhere });
    assert!(ears.0.next().await.is_none(), "nothing after the last line");
    let waiting = rig.ask(&vm, Route::Waiting { after: 20 }, Value::Null).await.expect("a list");
    assert_eq!(waiting["messages"].as_array().map(Vec::len), Some(11));
    assert_eq!((&waiting["messages"][0]["number"], &waiting["messages"][10]["state"], &waiting["more"]), (&json!(21), &json!("handed"), &json!(false)));
    assert_eq!(waiting["messages"][0].get("text"), None);
}

/// A listener's end, for each of its reasons, and at once.
#[tokio::test(start_paused = true)]
async fn a_listener_is_told_why_it_ends() {
    let rig = Rig::new().await;
    let bye = |code| Event::Bye { code };
    let soon = |mut ears: Ears| async move { tokio::time::timeout(Duration::from_secs(1), ears.event()).await.expect("at once") };

    // A newer token of the same name, as soon as it is shown.
    let old = rig.caller("vm-1", &["lead"]).await;
    let ears = rig.listen(&old).await;
    let newer = rig.service.admit(rig.token("vm-1", &["lead"], NOW + 1), Route::Present).await.expect("a newer one");
    assert_eq!(soon(ears).await, bye(Code::TokenReplaced));
    assert_eq!(code(rig.service.listen(&old).await), Some(Code::TokenReplaced), "one that was admitted before");
    // The owner blocks the name.
    let ears = rig.listen(&newer).await;
    rig.cloud.put("CONTROL", "NAME#vm-1", json!({"at": NOW + 5, "released": 0}));
    rig.pass(10).await;
    assert_eq!(soon(ears).await, bye(Code::TokenRevoked));
    // He takes one token back, or its key.
    let vm = rig.caller("vm-2", &["lead"]).await;
    let ears = rig.listen(&vm).await;
    let list = [RevokedEntry { jti: Some(vm.jti.clone()), exp: Some(vm.exp), kid: None }];
    let good = rig.house.keys().expect("both lists");
    *lock(&rig.house.keys) = Some((Arc::clone(&good.0), Arc::new(AgentRevoked { entries: vec![], revoked: Revoked::new(&list) })));
    rig.pass(10).await;
    assert_eq!(soon(ears).await, bye(Code::TokenRevoked));
    *lock(&rig.house.keys) = Some(good.clone());
    let ears = rig.listen(&rig.caller("vm-3", &["lead"]).await).await;
    let other = RingKey { kid: "another-key".into(), ..good.0.ring[0].clone() };
    *lock(&rig.house.keys) = Some((Arc::new(AgentKey { entries: vec![], ring: vec![other] }), Arc::clone(&good.1)));
    rig.pass(10).await;
    assert_eq!(soon(ears).await, bye(Code::TokenRevoked));
    *lock(&rig.house.keys) = Some(good.clone());
    // The lists are gone, or he switches it off, or it ends.
    let ears = rig.listen(&rig.caller("vm-4", &["lead"]).await).await;
    *lock(&rig.house.keys) = None;
    rig.pass(10).await;
    assert_eq!(soon(ears).await, bye(Code::Off));
    *lock(&rig.house.keys) = Some(good);
    let ears = rig.listen(&rig.caller("vm-5", &["lead"]).await).await;
    rig.cloud.put("CONTROL", "SWITCH", json!({"on": false, "at": rig.now()}));
    rig.pass(10).await;
    assert_eq!(soon(ears).await, bye(Code::Off));
    assert_eq!(code(rig.service.open()), Some(Code::Off));
    rig.cloud.put("CONTROL", "SWITCH", json!({"on": true, "at": rig.now()}));
    rig.pass(10).await;
    // Its token ends.
    let mut ears = rig.listen(&rig.caller("vm-6", &["lead"]).await).await;
    rig.pass(NOW + TOKEN_TTL_S - rig.now() - 100).await;
    assert_eq!(ears.event().await, bye(Code::TokenEnded));
    assert!((NOW + TOKEN_TTL_S..=NOW + TOKEN_TTL_S + TICK_S).contains(&rig.now()), "{}", rig.now());
    drop(ears);
    let ears = rig.listen(&rig.service.admit(rig.token("vm-7", &["lead"], rig.now()), Route::Listen).await.expect("a token")).await;
    rig.service.end().await;
    assert_eq!(soon(ears).await, bye(Code::Off));
    assert_eq!(rig.service.numbers().listeners, 0, "each gave its place back");
}

#[tokio::test(start_paused = true)]
async fn what_a_blocked_name_sent_is_taken_back_and_comes_after_the_release() {
    let rig = Rig::new().await;
    let (bad, good) = (rig.caller("bad", &["vm-1"]).await, rig.caller("good", &["vm-1"]).await);
    let vm = rig.caller("vm-1", &["bad"]).await;
    let mut ears = rig.listen(&vm).await;
    for (from, text) in [(&bad, "one"), (&bad, "two"), (&good, "three")] {
        rig.send(from, &new(&["vm-1"], text)).await.expect("sent");
        ears.message().await;
    }
    rig.ask(&vm, Route::Report(1), json!({"state": "handed"})).await.expect("reported");
    rig.cloud.put("CONTROL", "NAME#bad", json!({"at": NOW + 1, "released": 0}));
    rig.pass(10).await;
    // Only what was pushed and not handed: the first is with the agent, the third is somebody else's.
    assert_eq!(ears.event().await, Event::Withdrawn { number: 2 });
    ears.quiet().await;
    assert_eq!(code(rig.service.admit(rig.token("bad", &["vm-1"], NOW), Route::Send).await), Some(Code::TokenRevoked));
    let waiting = rig.ask(&vm, Route::Waiting { after: 0 }, Value::Null).await.expect("a list");
    assert_eq!(waiting["messages"].as_array().expect("a list").iter().map(|m| m["number"].as_u64()).collect::<Vec<_>>(), [Some(3)]);
    assert_eq!(rig.ask(&vm, Route::Present, json!({})).await.expect("shown")["waiting"], json!(1));
    assert_eq!(code(rig.ask(&vm, Route::Message(2), Value::Null).await), Some(Code::NoSuchMessage));
    assert!(rig.ask(&vm, Route::Message(1), Value::Null).await.is_ok(), "it has this one already");
    // Another connection does not get them either.
    let mut ears = rig.listen(&vm).await;
    assert_eq!(ears.message().await.0, 3);
    ears.quiet().await;
    // A token from before the block stays refused; what was sent before it comes now, and this connection has not brought
    // what is in work yet.
    rig.cloud.put("CONTROL", "NAME#bad", json!({"at": NOW + 1, "released": rig.now()}));
    rig.pass(10).await;
    assert_eq!(ears.message().await, (1, true, "one".into()));
    assert_eq!(ears.message().await, (2, false, "two".into()));
    ears.quiet().await;
    assert_eq!(code(rig.service.admit(rig.token("bad", &["vm-1"], NOW + 1), Route::Send).await), Some(Code::TokenRevoked));
    assert!(rig.service.admit(rig.token("bad", &["vm-1"], NOW + 2), Route::Send).await.is_ok());
    rig.recorded().await;
    assert_eq!((rig.others("blocked").len(), rig.others("released").len()), (1, 1));
    assert_eq!((rig.log("blocked").len(), rig.log("released").len()), (1, 1));
}

/// The receiver has it already, its program comes back while the sender is blocked, and then the owner releases the sender.
#[tokio::test(start_paused = true)]
async fn a_message_in_work_comes_again_after_a_block_and_a_release() {
    let rig = Rig::new().await;
    let (bad, vm) = (rig.caller("bad", &["vm-1"]).await, rig.caller("vm-1", &["bad"]).await);
    for n in 1..=2 {
        assert_eq!(rig.send(&bad, &new(&["vm-1"], "work")).await, Ok(n));
    }
    rig.ask(&vm, Route::Report(1), json!({"state": "handed"})).await.expect("reported");
    let block = |released: u64| rig.cloud.put("CONTROL", "NAME#bad", json!({"at": NOW + 1, "released": released}));
    block(0);
    rig.pass(10).await;
    let mut ears = rig.listen(&vm).await;
    ears.quiet().await;
    block(rig.now());
    rig.pass(10).await;
    let heard = [ears.message().await, ears.message().await].map(|(number, again, _)| (number, again));
    assert_eq!(heard, [(1, true), (2, false)]);
    // Once is enough, whatever the owner does next.
    rig.ask(&vm, Route::Report(2), json!({"state": "handed"})).await.expect("reported");
    rig.service.0.hub.owner_changed();
    ears.quiet().await;
}

/// What AWS says of a read beside a transaction: of its items some can be new to it and others not yet.
#[tokio::test(start_paused = true)]
async fn a_sweep_beside_a_send_hides_no_message() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    assert_eq!(rig.send(&lead, &new(&["vm-1"], "one")).await, Ok(1));
    rig.ask(&vm, Route::Report(1), json!({"state": "confirmed"})).await.expect("reported");
    let mut ears = rig.listen(&vm).await;
    ears.quiet().await;
    rig.cloud.trouble(Of::Table, "", Trouble::Halves(Duration::from_secs(1)), 1);
    let two = new(&["vm-1"], "two");
    let (sent, ()) = tokio::join!(rig.send(&lead, &two), async {
        crate::test_aws::until(|| rig.cloud.items("NAMES").iter().any(|(name, item)| name == "vm-1" && item["next"] == 3)).await;
        assert_eq!(rig.states("vm-1").len(), 1, "half of it");
        rig.service.sweep().await.expect("a sweep");
    });
    assert_eq!(sent, Ok(2));
    assert_eq!(ears.message().await, (2, false, "two".into()));
    let mut ears = rig.listen(&vm).await;
    assert_eq!(ears.message().await, (2, false, "two".into()));
}

/// Number 2 is there while number 1 is on its way: they come in their order, both on this connection.
#[tokio::test(start_paused = true)]
async fn a_listener_waits_for_a_number_that_is_on_its_way() {
    let rig = Rig::new().await;
    let (one, two, lead) = (rig.caller("vm-1", &["lead"]).await, rig.caller("vm-2", &["lead"]).await, rig.caller("lead", &["vm-1"]).await);
    let mut ears = rig.listen(&lead).await;
    ears.quiet().await;
    rig.cloud.trouble(Of::Table, "", Trouble::Halves(Duration::from_secs(5)), 1);
    let (first, second) = (new(&["lead"], "first"), new(&["lead"], "second"));
    let (sent, (), heard) = tokio::join!(rig.send(&one, &first), async {
        crate::test_aws::until(|| rig.cloud.items("NAMES").iter().any(|(name, item)| name == "lead" && item["next"] == 2)).await;
        assert_eq!(rig.send(&two, &second).await, Ok(1));
        assert_eq!(rig.states("lead"), [(2, "stored".to_string())]);
        // Nobody asks for a list in vain meanwhile.
        let waiting = rig.ask(&lead, Route::Waiting { after: 0 }, Value::Null).await.expect("a list");
        assert_eq!((&waiting["messages"][0]["number"], &waiting["more"]), (&json!(2), &json!(false)));
    }, async { [ears.message().await, ears.message().await] });
    assert_eq!(sent, Ok(1));
    assert_eq!(heard, [(1, false, "first".into()), (2, false, "second".into())]);
    ears.quiet().await;
    // A number that is missing for good holds nothing back for longer than a few minutes.
    rig.cloud.put("NAMES", "lead", {
        let mut lead = rig.cloud.items("NAMES").into_iter().find(|(name, _)| name == "lead").expect("its item").1;
        lead["next"] = json!(4);
        lead
    });
    rig.send(&two, &new(&["lead"], "fourth")).await.expect("sent");
    let began = Instant::now();
    assert_eq!(ears.message().await.0, 4);
    assert!(began.elapsed() < Duration::from_secs(400), "{:?}", began.elapsed());
}

/// The table takes the end of a message that waited too long, its answer is lost, and then nothing answers for a while.
#[tokio::test(start_paused = true)]
async fn an_outage_in_a_sweep_leaves_a_step_in_the_record() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1"]).await;
    let one = new(&["vm-1"], "one");
    assert_eq!(rig.send(&lead, &one).await, Ok(1));
    rig.pass(WAIT_S + 10).await;
    let expired = |rig: &Rig| rig.record_of(&record::message_id("lead", &one.id)).iter().filter(|key| key.ends_with("-expired.json")).count();
    // First the write itself does not come through either: the guess was wrong, and the next sweep makes it good.
    for trouble in [Trouble::HangUp, Trouble::Lost] {
        rig.cloud.trouble(Of::Table, "TransactWriteItems", trouble, 3);
        rig.cloud.trouble(Of::Table, "GetItem BOX#", Trouble::HangUp, 1_000);
        let _ = rig.service.sweep().await;
        rig.cloud.trouble_ends();
        assert_eq!(rig.cloud.items("NAMES").iter().find(|(name, _)| name == "vm-1").expect("its item").1["low"], 1, "the next sweep looks at it again");
    }
    assert_eq!(rig.states("vm-1"), [(1, "expired".to_string())]);
    rig.pass(3_600).await;
    assert_eq!(rig.service.sweep().await, Ok(0));
    rig.recorded().await;
    assert_eq!(expired(&rig), 1);
    assert!(rig.log("step").iter().any(|line| line["state"] == "expired"));
    assert_eq!(rig.service.numbers().lost, 0);
}

#[tokio::test(start_paused = true)]
async fn after_seven_days_a_message_ends_and_everybody_can_see_it() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    for text in ["taken", "pushed"] {
        rig.send(&lead, &new(&["vm-1"], text)).await.expect("sent");
    }
    rig.ask(&vm, Route::Report(1), json!({"state": "confirmed"})).await.expect("reported");
    assert_eq!(rig.service.sweep().await, Ok(0));
    rig.pass(WAIT_S - 5).await;
    let (lead, vm) = (rig.service.admit(rig.token("lead", &["vm-1"], rig.now()), Route::Send).await, rig.service.admit(rig.token("vm-1", &["lead"], rig.now()), Route::Send).await);
    let (lead, vm) = (lead.expect("a new token"), vm.expect("a new token"));
    let mut ears = rig.listen(&vm).await;
    assert_eq!(ears.message().await.2, "pushed");
    rig.pass(10).await;
    assert_eq!(rig.service.sweep().await, Ok(1));
    assert_eq!(ears.event().await, Event::Withdrawn { number: 2 });
    assert_eq!(code(rig.ask(&vm, Route::Message(2), Value::Null).await), Some(Code::NoSuchMessage), "who has not taken it by then never gets it");
    assert_eq!(rig.ask(&vm, Route::Message(1), Value::Null).await.map(|m| m["text"].clone()), Ok(json!("taken")));
    let status = rig.ask(&lead, Route::Status(2), Value::Null).await.expect("a status");
    assert_eq!(status["receivers"], json!([{"name": "vm-1", "state": "expired", "since": NOW + WAIT_S}]));
    rig.recorded().await;
    assert!(rig.cloud.objects("record/").iter().any(|key| key.ends_with(&format!("/step-vm-1-2-{}-expired.json", NOW + WAIT_S))));
    assert_eq!(rig.log("step").last().map(|line| line["state"].clone()), Some(json!("expired")));
    assert_eq!(rig.service.sweep().await, Ok(0));
}

#[tokio::test(start_paused = true)]
async fn a_name_that_begins_anew_gets_nothing_older() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    for text in ["one", "two"] {
        rig.send(&lead, &new(&["vm-1"], text)).await.expect("sent");
    }
    let shown = rig.ask(&vm, Route::Present, json!({})).await.expect("shown");
    assert_eq!(shown, json!({"name": "vm-1", "now": NOW, "exp": NOW + TOKEN_TTL_S, "waiting": 2}));
    let fresh = json!({"fresh": uuid::Uuid::now_v7().to_string()});
    let shown = rig.ask(&vm, Route::Present, fresh.clone()).await.expect("shown");
    assert_eq!(shown["waiting"], json!(0));
    assert_eq!(code(rig.ask(&vm, Route::Message(1), Value::Null).await), Some(Code::NoSuchMessage));
    rig.send(&lead, &new(&["vm-1"], "three")).await.expect("sent");
    // The same request again is no new beginning.
    assert_eq!(rig.ask(&vm, Route::Present, fresh).await.map(|shown| shown["waiting"].clone()), Ok(json!(1)));
    let mut ears = rig.listen(&vm).await;
    assert_eq!(ears.message().await, (3, false, "three".into()));
    rig.recorded().await;
    assert_eq!(rig.states("vm-1"), [(1, "expired".into()), (2, "expired".into()), (3, "stored".into())]);
    assert_eq!(rig.log("step").len(), 2);
    let status = rig.ask(&lead, Route::Status(1), Value::Null).await.expect("a status");
    assert_eq!(status["receivers"][0]["state"], json!("expired"));
}

/// The connection of a sender goes away at some place of the send. Before the table nothing has happened; from there on the
/// message arrives. Either way the same request again gets its number, and the receiver has it once.
#[tokio::test(start_paused = true)]
async fn a_sender_that_goes_away_leaves_all_or_nothing_and_no_memory() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let mut ears = rig.listen(&vm).await;
    let free = rig.service.0.room.free();
    let late = Trouble::Late(Duration::from_secs(4));
    let places = [
        (Of::Table, "GetItem SEND#", false),
        (Of::Table, "GetItem PAIR#", false),
        (Of::S3, "message.json", false),
        (Of::Table, "PutItem MSG#", true),
        (Of::Table, "TransactWriteItems", true),
    ];
    for (number, (of, what, arrives)) in (1..).zip(places) {
        let message = new(&["vm-1"], &"x".repeat(50_000));
        rig.cloud.trouble(of, what, late.clone(), 1);
        let went = tokio::time::timeout(Duration::from_secs(2), rig.send(&lead, &message)).await;
        assert!(went.is_err(), "{what}: {went:?}");
        if arrives {
            assert_eq!(ears.message().await.0, number, "{what}");
        } else {
            assert_eq!(rig.service.0.room.free(), free, "{what}: its place is free at once");
            ears.quiet().await;
        }
        assert_eq!(rig.send(&lead, &message).await, Ok(number), "{what}");
        if !arrives {
            assert_eq!(ears.message().await.0, number, "{what}");
        }
        ears.quiet().await;
        assert_eq!(rig.service.0.room.free(), free, "{what}");
    }
    // A report that was cut off is in the table and in the record.
    rig.cloud.trouble(Of::Table, "UpdateItem BOX#vm-1", late, 1);
    let went = tokio::time::timeout(Duration::from_secs(2), rig.ask(&vm, Route::Report(1), json!({"state": "handed"}))).await;
    assert!(went.is_err());
    tokio::time::sleep(Duration::from_secs(10)).await;
    rig.recorded().await;
    assert!(rig.cloud.objects("record/").iter().any(|key| key.contains("/step-vm-1-1-") && key.ends_with("-handed.json")));
}

#[tokio::test(start_paused = true)]
async fn only_the_newest_token_counts_and_an_old_one_costs_nothing() {
    let mut rig = Rig::new().await;
    let (old, newest) = (rig.token("vm-1", &["lead"], NOW), rig.token("vm-1", &["lead"], NOW + 1));
    for token in [&old, &newest, &newest] {
        assert!(rig.service.admit(token.clone(), Route::Send).await.is_ok());
    }
    let calls = rig.cloud.calls().len();
    let twin = rig.token("vm-1", &["lead"], NOW + 1);
    for token in [&old, &twin] {
        assert_eq!(code(rig.service.admit(token.clone(), Route::Send).await), Some(Code::TokenReplaced));
    }
    assert!(rig.service.admit(newest.clone(), Route::Send).await.is_ok());
    assert_eq!(rig.cloud.calls().len(), calls, "known here");
    // The table keeps it over a restart, and after one look it is known again.
    rig.restart().await;
    assert_eq!(code(rig.service.admit(old.clone(), Route::Send).await), Some(Code::TokenReplaced));
    let calls = rig.cloud.calls().len();
    for _ in 0..100 {
        assert_eq!(code(rig.service.admit(old.clone(), Route::Send).await), Some(Code::TokenReplaced));
    }
    assert_eq!(rig.cloud.calls().len(), calls);
    assert!(rig.service.admit(newest.clone(), Route::Send).await.is_ok(), "the old one used up nothing of it");
    // The table does not answer: nobody is let in by a guess.
    rig.cloud.trouble(Of::Table, "GetItem NAMES/lead", Trouble::HangUp, 3);
    assert_eq!(code(rig.service.admit(rig.token("lead", &["vm-1"], NOW), Route::Send).await), Some(Code::StoreFault));
}

#[tokio::test(start_paused = true)]
async fn a_name_asks_five_times_a_second_and_twenty_times_at_once() {
    let rig = Rig::new().await;
    let (token, other) = (rig.token("vm-1", &["lead"], NOW), rig.token("vm-2", &["lead"], NOW));
    let admit = || rig.service.admit(token.clone(), Route::Send);
    for n in 0..20 {
        assert!(admit().await.is_ok(), "{n}");
    }
    let refused = admit().await.expect_err("the 21st");
    assert_eq!((refused.code, refused.until), (Code::Busy, Some(rig.now() + 1)));
    assert!(rig.service.admit(other, Route::Send).await.is_ok(), "another name has its own");
    rig.pass(1).await;
    let more = futures_ok(&admit, 20).await;
    assert!((5..=8).contains(&more), "{more}");
}

/// How many of `n` go through.
async fn futures_ok<F: std::future::Future<Output = Result<Caller, Refused>>>(ask: &impl Fn() -> F, n: usize) -> usize {
    let mut good = 0;
    for _ in 0..n {
        good += usize::from(ask().await.is_ok());
    }
    good
}

#[tokio::test(start_paused = true)]
async fn without_the_owners_word_or_keys_nothing_is_open() {
    let rig = Rig::new().await;
    let vm = rig.caller("vm-1", &["lead"]).await;
    let mut ears = rig.listen(&vm).await;
    rig.minder.abort();
    // The table is silent: a minute is let pass, as what the owner said can hardly have changed.
    rig.cloud.trouble(Of::Table, "Query", Trouble::HangUp, 1_000);
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert!(rig.service.poll_control().await.is_err());
    assert_eq!(rig.service.open(), Ok(()));
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(code(rig.service.open()), Some(Code::Off));
    assert_eq!(code(rig.service.admit(rig.token("vm-1", &["lead"], NOW + 1), Route::Send).await), Some(Code::Off));
    assert!(rig.service.poll_control().await.is_err());
    assert_eq!(ears.event().await, Event::Bye { code: Code::Off });

    let rig = Rig::new().await;
    rig.minder.abort();
    std::fs::remove_file(rig.dir.path().join("aws.json")).expect("the file");
    assert!(rig.aws.refresh().is_err());
    assert_eq!(code(rig.service.open()), Some(Code::Off));
}

#[tokio::test(start_paused = true)]
async fn forty_listen_and_each_message_wakes_its_receivers_alone() {
    let rig = Rig::new().await;
    let names: Vec<String> = (0..LISTENERS_MAX).map(|n| format!("vm-{n}")).collect();
    let (mut all, mut callers) = (Vec::new(), Vec::new());
    for name in &names {
        callers.push(rig.caller(name, &["lead"]).await);
        all.push(rig.listen(&callers[callers.len() - 1]).await);
    }
    let late = rig.caller("late", &["lead"]).await;
    assert_eq!(code(rig.service.listen(&late).await), Some(Code::Busy));
    assert_eq!(rig.service.numbers().listeners, LISTENERS_MAX);
    let to: Vec<&str> = names.iter().map(String::as_str).collect();
    let lead = rig.caller("lead", &to).await;
    for half in to.chunks(20) {
        rig.send(&lead, &new(half, "to all of you")).await.expect("sent");
    }
    for ears in &mut all {
        assert_eq!(ears.message().await, (1, false, "to all of you".into()));
    }
    let calls = rig.cloud.calls().iter().filter(|call| call.contains("BODY")).count();
    assert_eq!(calls, LISTENERS_MAX + 2, "each text is read for its own line and written once: no text stays here");
    // One that listens already may come again, and one that goes makes room.
    drop(rig.listen(&callers[7]).await);
    assert_eq!(rig.service.numbers().listeners, LISTENERS_MAX - 1);
    assert!(rig.service.listen(&late).await.is_ok());
    drop(all);
    assert_eq!((rig.service.numbers().listeners, rig.service.0.lines.free()), (0, 2 * 1_048_576));
}

/// Three listeners take nothing, each with a large line in its hands, and one more large message waits for a place. A small
/// one comes at once all the same.
#[tokio::test(start_paused = true)]
async fn large_lines_that_nobody_takes_keep_no_small_one_waiting() {
    let rig = Rig::new().await;
    assert!(rig.service.0.large_lines.free() >= message_place(u64::MAX), "the largest line has a place in the part");
    let far = ["vm-2", "vm-3", "vm-4", "vm-5"];
    let lead = rig.caller("lead", &[&far[..], &["vm-6"]].concat()).await;
    let text = "\u{1}".repeat(62_000);
    let (mut ears, mut lines) = (Vec::new(), Vec::new());
    for name in far {
        let mut one = rig.listen(&rig.caller(name, &["lead"]).await).await;
        rig.send(&lead, &new(&[name], &text)).await.expect("sent");
        if name != "vm-5" {
            lines.push(one.0.next().await.expect("a line"));
        }
        ears.push(one);
    }
    let mut small = rig.listen(&rig.caller("vm-6", &["lead"]).await).await;
    let (mut last, began) = (ears.pop().expect("vm-5"), Instant::now());
    let waits = async {
        assert_eq!(last.next().await, Event::Tick, "no place for the fourth large one");
        last
    };
    let comes = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        rig.send(&lead, &new(&["vm-6"], "small")).await.expect("sent");
        assert_eq!(small.message().await.2, "small");
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    };
    let (mut last, ()) = tokio::join!(waits, comes);
    lines.clear();
    assert_eq!(last.message().await.2, text);
}

/// A room for one large line only: while one reader takes nothing, the other one hears its ticks, and its message is not lost.
#[tokio::test(start_paused = true)]
async fn a_listener_that_waits_for_a_place_gives_signs_of_life() {
    let room = 703 * 1_024;
    let rig = Rig::with_lines(room).await;
    let lead = rig.caller("lead", &["vm-1", "vm-2"]).await;
    let (one, two) = (rig.caller("vm-1", &["lead"]).await, rig.caller("vm-2", &["lead"]).await);
    let (mut slow, mut other) = (rig.listen(&one).await, rig.listen(&two).await);
    let text = "ä\n".repeat(TEXT_MAX / 3);
    rig.send(&lead, &new(&["vm-1", "vm-2"], &text)).await.expect("sent");
    let line = slow.0.next().await.expect("a line");
    assert!(line.bytes.len() > text.len());
    assert_eq!(rig.service.0.lines.free(), room - line.bytes.len().div_ceil(1_024) * 1_024, "the line's own size and no more");
    assert_eq!(other.next().await, Event::Tick);
    // From one sign to the next: the paused clock may have moved on between the listener's start and here.
    let first = rig.now();
    assert_eq!(other.next().await, Event::Tick);
    assert!((TICK_S - 1..=TICK_S + 1).contains(&(rig.now() - first)), "{}", rig.now() - first);
    // Its end does not wait for a place.
    let third = rig.listen(&two).await;
    assert_eq!(other.next().await, Event::Bye { code: Code::Elsewhere });
    let mut other = third;
    drop(line);
    assert_eq!(other.message().await, (1, false, text));
    drop((slow, other));
    assert_eq!(rig.service.0.lines.free(), room);
}

/// The table has a fault while somebody listens: signs of life go on, and the message comes when it is back.
#[tokio::test(start_paused = true)]
async fn a_listener_outlives_a_fault_of_the_table() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let mut ears = rig.listen(&vm).await;
    ears.quiet().await;
    for (what, times) in [("Query", 6), ("GetItem MSG#", 6)] {
        rig.cloud.trouble(Of::Table, what, Trouble::HangUp, times);
        let number = rig.send(&lead, &new(&["vm-1"], what)).await.expect("sent");
        assert_eq!(ears.message().await, (number, false, what.into()));
    }
    rig.cloud.trouble(Of::Table, "GetItem MSG#", Trouble::Late(Duration::from_secs(9)), 6);
    let number = rig.send(&lead, &new(&["vm-1"], "slow")).await.expect("sent");
    assert_eq!(ears.message().await.0, number);
    // A body that is not there keeps nobody from the next one.
    drop(ears);
    let broken = new(&["vm-1"], "broken");
    rig.send(&lead, &broken).await.expect("sent");
    rig.cloud.put(&format!("MSG#{}", record::message_id("lead", &broken.id)), "BODY", json!({"text": 7}));
    let number = rig.send(&lead, &new(&["vm-1"], "next")).await.expect("sent");
    let mut ears = rig.listen(&vm).await;
    for _ in 0..number - 2 {
        assert_ne!(ears.message().await.2, "broken");
    }
    assert_eq!(ears.message().await, (number, false, "next".into()));
}

/// A file's bytes with `inside` somewhere in the middle.
fn text_file(bytes: usize, inside: &str) -> Vec<u8> {
    let line = "one line of a long and harmless text\n";
    let half = line.repeat(bytes / line.len() / 2 + 1);
    format!("{half}{inside}\n{half}").into_bytes()
}

#[tokio::test(start_paused = true)]
async fn a_file_is_checked_copied_and_given_by_a_link() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let (text, picture) = (text_file(300_000, "end"), [&b"\x89PNG\r\n\x1a\n\0"[..], password_line().as_bytes()].concat());
    let files = vec![rig.upload(&lead, "report.md", &text).await, rig.upload(&lead, "a b.png", &picture).await];
    let message = NewMessage { files, ..new(&["vm-1"], "") };
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    let got = rig.ask(&vm, Route::Message(1), Value::Null).await.expect("the message");
    let sha = |bytes: &[u8]| hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes));
    let expected = json!([{"index": 1, "name": "report.md", "size": text.len(), "sha256": sha(&text)}, {"index": 2, "name": "a b.png", "size": picture.len(), "sha256": sha(&picture)}]);
    assert_eq!(got["files"], expected);
    for (caller, k, bytes) in [(&vm, 1, &text), (&vm, 2, &picture), (&lead, 2, &picture)] {
        let link = rig.ask(caller, Route::Download(1, k), Value::Null).await.expect("a link");
        assert_eq!((&link["file"], &link["expires_at"]), (&expected[k as usize - 1], &json!(rig.now() + DOWNLOAD_LINK_S)));
        assert!(link["url"].as_str().is_some_and(|url| url.contains("X-Amz-Expires=300&")), "five minutes");
        let (status, _, body) = rig.cloud.follow("GET", link["url"].as_str().expect("a url"), &BTreeMap::new(), b"").await;
        assert_eq!((status, &body), (200, bytes));
    }
    for k in [0, 3, u32::MAX] {
        assert_eq!(code(rig.ask(&vm, Route::Download(1, k), Value::Null).await), Some(Code::NoSuchMessage));
    }
    // Its entry is written before the answer: no link without it, and nothing of it waits where the others' entries do.
    rig.recorded().await;
    rig.cloud.trouble(Of::S3, "PUT record/", Trouble::HangUp, 1_000);
    assert_eq!(code(rig.ask(&vm, Route::Download(1, 1), Value::Null).await), Some(Code::StoreFault));
    assert_eq!(rig.service.numbers().waiting, 0);
    rig.cloud.trouble_ends();
    rig.recorded().await;
    let id = record::message_id("lead", &message.id);
    let kept = rig.record_of(&id);
    // The second in the name is the clock's at the entry: under a paused clock it can be later than the first one.
    assert!(kept.contains(&"file-1".to_string()) && kept.iter().any(|k| k.starts_with("step-vm-1-1-") && k.ends_with("-fetched-2.json")), "{kept:?}");
    assert_eq!(rig.log("fetched").len(), 3);
    // Neither a link nor a key of it went into the log.
    let log = rig.log_text();
    assert!(!log.contains("https://") && !log.to_lowercase().contains("x-amz"));
    // The binary one was looked at and not read; the same request again reads nothing.
    let calls = rig.cloud.calls().len();
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    assert!(rig.cloud.calls()[calls..].iter().all(|call| !call.starts_with("S3 GET") && !call.starts_with("S3 COPY")));
}

#[tokio::test(start_paused = true)]
async fn a_file_that_is_not_what_it_should_be_sends_nothing() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let secret = rig.upload(&lead, "notes.txt", &text_file(200_000, &password_line())).await;
    // As an old editor writes it, with one letter that is no UTF-8.
    let old = rig.upload(&lead, "notes.txt", &[b"caf\xe9\n".to_vec(), text_file(200_000, &password_line())].concat()).await;
    let token = rig.upload(&lead, "notes.txt", &text_file(200_000, &token_head())).await;
    let damaged = rig.upload(&lead, "a.txt", b"plain").await;
    let theirs = rig.upload(&vm, "a.txt", b"plain").await;
    let announced = json!({"files": [{"name": "a", "size": 5, "sha256": "0a".repeat(32)}]});
    let never = rig.ask(&lead, Route::Files, announced).await.expect("a link")["uploads"][0]["upload"].as_str().expect("an id").to_string();
    let good = rig.upload(&lead, "a.txt", b"plain").await;
    // What was announced is not what lies there.
    rig.cloud.put("UPLOAD#lead", &damaged, json!({"file": "a.txt", "size": 5, "sha256": "0b".repeat(32), "ttl": NOW + 1_000}));
    let cases = [
        ("a secret", secret, Code::SecretFound),
        ("a secret in Latin-1", old, Code::SecretFound),
        ("a token", token, Code::SecretFound),
        ("another hash", damaged, Code::FileMissing),
        ("somebody else's", theirs, Code::FileMissing),
        ("never uploaded", never, Code::FileMissing),
        ("nobody's", uuid::Uuid::now_v7().to_string(), Code::FileMissing),
    ];
    for (what, upload, expected) in cases {
        let refused = rig.send(&lead, &NewMessage { files: vec![good.clone(), upload], ..new(&["vm-1"], "see the files") }).await.expect_err(what);
        assert_eq!(refused.code, expected, "{what}");
        if expected == Code::SecretFound {
            assert!(refused.text.starts_with("File 2 holds "), "{refused:?}");
        }
    }
    assert_eq!((rig.states("vm-1").len(), rig.cloud.objects("record/").iter().filter(|key| key.ends_with("message.json")).count()), (0, 0));
    // The day's bytes.
    let big = |size: u64| json!({"files": (0..10).map(|n| json!({"name": n.to_string(), "size": size, "sha256": "0a".repeat(32)})).collect::<Vec<_>>()});
    assert!(rig.ask(&vm, Route::Files, big(FILE_BYTES_PER_DAY / 10 - 50_000)).await.is_ok());
    let refused = rig.ask(&vm, Route::Files, big(1)).await.expect_err("used up");
    assert_eq!((refused.code, refused.until), (Code::FilesUsedUp, Some(NOW / 86_400 * 86_400 + 86_400)));
    // Small ones have an end too: no more than 10,000 a day.
    let small = rig.caller("vm-2", &["lead"]).await;
    let links = rig.ask(&small, Route::Files, big(1)).await.expect("links");
    assert!(links["uploads"][9]["url"].as_str().is_some_and(|url| url.contains("X-Amz-Expires=600&")), "ten minutes");
    assert_eq!(rig.cloud.items("DAY#vm-2")[0].1["bytes"].as_u64(), Some(10 * FILE_BYTES_PER_DAY / 10_000));
}

/// How often the bucket gave out an upload, its beginning for the first look included.
fn reads(rig: &Rig, upload: &str) -> usize {
    rig.cloud.calls().iter().filter(|call| call.contains("GET upload/") && call.contains(upload)).count()
}

/// The filter reads an upload once, however often messages name it, and also when the connection was cut in the middle.
#[tokio::test(start_paused = true)]
async fn an_upload_is_read_once() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1"]).await;
    let with = |upload: &str| NewMessage { files: vec![upload.to_string()], ..new(&["vm-1"], "see the file") };
    let bad = rig.upload(&lead, "notes.txt", &text_file(200_000, &password_line())).await;
    for _ in 0..3 {
        let refused = rig.send(&lead, &with(&bad)).await.expect_err("a secret");
        assert_eq!((refused.code, refused.text.contains("password")), (Code::SecretFound, true), "{refused:?}");
    }
    assert_eq!(reads(&rig, &bad), 2, "its beginning and the whole");
    // The caller goes away while the file is at work.
    let good = rig.upload(&lead, "notes.txt", &text_file(200_000, "end")).await;
    rig.cloud.trouble(Of::S3, "GET upload/", Trouble::Late(Duration::from_secs(4)), 2);
    let message = with(&good);
    assert!(tokio::time::timeout(Duration::from_secs(5), rig.send(&lead, &message)).await.is_err());
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    assert_eq!(reads(&rig, &good), 2);
    let kept = rig.cloud.object(&format!("record/{}/file-1", record::message_id("lead", &message.id)));
    assert!(kept == Some(text_file(200_000, "end")));
}

/// One name's files take one turn, whatever it sends: the other names' files go on.
#[tokio::test(start_paused = true)]
async fn one_name_cannot_take_all_turns_for_files() {
    let rig = Rig::new().await;
    let (greedy, good) = (rig.caller("vm-9", &["vm-1"]).await, rig.caller("lead", &["vm-1"]).await);
    let with = |files: Vec<String>| NewMessage { files, ..new(&["vm-1"], "see the file") };
    let mut messages = Vec::new();
    for n in 0..4 {
        messages.push(with(vec![rig.upload(&greedy, "a.txt", format!("slow {n}").as_bytes()).await]));
    }
    let mine = with(vec![rig.upload(&good, "a.txt", b"quick").await]);
    rig.cloud.trouble(Of::S3, "GET upload/vm-9", Trouble::Late(Duration::from_secs(9)), 1_000);
    let slow = async { tokio::join!(rig.send(&greedy, &messages[0]), rig.send(&greedy, &messages[1]), rig.send(&greedy, &messages[2]), rig.send(&greedy, &messages[3])) };
    let quick = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let asked = Instant::now();
        assert!(rig.send(&good, &mine).await.is_ok());
        // Less than one slow answer of S3: it waited for no file of the other one.
        assert!(asked.elapsed() < Duration::from_secs(9), "{:?}", asked.elapsed());
    };
    let (sent, ()) = tokio::join!(slow, quick);
    let mut sent = [sent.0, sent.1, sent.2, sent.3].map(|sent| sent.map(|_| ()).map_err(|refused| refused.code));
    sent.sort_by_key(Result::is_err);
    assert_eq!(sent, [Ok(()), Err(Code::Busy), Err(Code::Busy), Err(Code::Busy)], "its others hear that soon and can come again");
}

/// The message that begins a pause leaves its uploads for another one.
#[tokio::test(start_paused = true)]
async fn a_pause_takes_no_uploads() {
    let rig = Rig::new().await;
    let token = Verified { claims: Claims { per_hour: 2, ..claims("lead", &["vm-1"], NOW) }, kid: KEY.into() };
    let lead = rig.service.admit(token, Route::Present).await.expect("a good token");
    let upload = rig.upload(&lead, "a.txt", b"plain").await;
    for n in 1..=2 {
        assert_eq!(rig.send(&lead, &new(&["vm-1"], "x")).await, Ok(n));
    }
    let with = || NewMessage { files: vec![upload.clone()], ..new(&["vm-1"], "see the file") };
    assert_eq!(code(rig.send(&lead, &with()).await), Some(Code::Paused));
    assert_eq!(rig.log("paused").len(), 1);
    rig.pass(PAUSE_S + 1).await;
    assert_eq!(rig.send(&lead, &with()).await, Ok(3), "another message");
}

/// An upload belongs to the message that takes it, or the day's limit would count one upload for any number of copies.
#[tokio::test(start_paused = true)]
async fn an_upload_goes_with_one_message() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1"]).await;
    let (upload, bad) = (rig.upload(&lead, "a.txt", b"plain").await, rig.upload(&lead, "b.txt", password_line().as_bytes()).await);
    let with = |files: &[&String]| NewMessage { files: files.iter().map(|f| f.to_string()).collect(), ..new(&["vm-1"], "see the file") };
    // A refused message leaves it for the next one.
    assert_eq!(code(rig.send(&lead, &with(&[&upload, &bad])).await), Some(Code::SecretFound));
    let first = with(&[&upload]);
    rig.cloud.trouble(Of::Table, "TransactWriteItems", Trouble::HangUp, 1_000);
    assert_eq!(code(rig.send(&lead, &first).await), Some(Code::StoreFault));
    rig.cloud.trouble_ends();
    assert_eq!(code(rig.send(&lead, &with(&[&upload])).await), Some(Code::FileMissing), "it is the first one's already");
    assert_eq!(rig.send(&lead, &first).await, Ok(1));
    assert_eq!(rig.cloud.objects("record/").iter().filter(|key| key.contains("/file-")).count(), 1);
    // Two at the same time: one of them has it.
    let upload = rig.upload(&lead, "a.txt", b"plain").await;
    let (one, two) = (with(&[&upload]), with(&[&upload]));
    let (one, two) = tokio::join!(rig.send(&lead, &one), rig.send(&lead, &two));
    let mut both = [one.map_err(|e| e.code), two.map_err(|e| e.code)];
    both.sort_by_key(Result::is_err);
    assert_eq!(both, [Ok(2), Err(Code::FileMissing)]);
}

/// Files that take long hold back other files, never a message without one. What takes too long is given up, and the same
/// message again goes on where it stopped.
#[tokio::test(start_paused = true)]
async fn slow_files_keep_no_other_message_waiting() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1"]).await;
    let slow = Trouble::Late(Duration::from_secs(9));
    let text = "\u{1}".repeat(TEXT_MAX / 2);
    let mut sends = Vec::new();
    for n in 0..4 {
        let from = rig.caller(&format!("vm-{}", 2 + n), &["vm-1"]).await;
        let mut files = Vec::new();
        for k in 0..5 {
            files.push(rig.upload(&from, &format!("{n}-{k}"), format!("file {n} {k}").as_bytes()).await);
        }
        sends.push((from, NewMessage { files, ..new(&["vm-1"], &text) }));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    rig.cloud.trouble(Of::S3, "HEAD upload/", slow.clone(), 1_000);
    rig.cloud.trouble(Of::S3, "GET upload/", slow, 1_000);
    let plain = new(&["vm-1"], &text);
    let began = Instant::now();
    let send = |n: usize| rig.send(&sends[n].0, &sends[n].1);
    let all = async { tokio::join!(send(0), send(1), send(2), send(3)) };
    let others = async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let asked = Instant::now();
        assert_eq!(rig.send(&lead, &plain).await, Ok(1));
        assert_eq!(rig.send(&sends[0].0, &new(&["vm-1"], "one of those whose files are at work")).await, Ok(1));
        // Less than one slow answer of S3: neither waited for a file.
        assert!(asked.elapsed() < Duration::from_secs(9), "{:?}", asked.elapsed());
        assert_eq!(rig.service.0.file_work.available_permits(), 0);
    };
    let (sent, ()) = tokio::join!(all, others);
    // 5 files of 27 s each do not fit into 120 s.
    for sent in [sent.0, sent.1, sent.2, sent.3] {
        assert_eq!(code(sent), Some(Code::FileUnchecked));
    }
    assert!((SEND_LIMIT..SEND_LIMIT + Duration::from_secs(5)).contains(&began.elapsed()), "{:?}", began.elapsed());
    // The file at hand is the last one of a send that was given up.
    tokio::time::sleep(Duration::from_secs(28)).await;
    assert_eq!((rig.service.0.room.free(), rig.service.0.file_work.available_permits()), (3 * 1_048_576, FILE_WORK));
    assert!(send(0).await.is_ok());
    assert!(sends[0].1.files.iter().all(|upload| reads(&rig, upload) == 2));
}

#[tokio::test(start_paused = true)]
async fn a_send_with_files_can_be_repeated_after_any_fault() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let mut ears = rig.listen(&vm).await;
    let s500 = Trouble::Status(500, "InternalError");
    let mut cases = Vec::new();
    for what in ["GetItem UPLOAD#", "UpdateItem UPLOAD#", "HEAD upload/", "GET upload/", "COPY record/"] {
        for trouble in [s500.clone(), Trouble::HangUp, Trouble::Lost, Trouble::Cut, Trouble::Throttle] {
            cases.push((what, trouble));
        }
    }
    cases.push(("COPY record/", Trouble::Status(200, "InternalError")));
    let mut failed = 0;
    for (number, (what, trouble)) in (1..).zip(cases) {
        let case = format!("{what} {trouble:?}");
        let text = text_file(100_000, &case);
        let message = NewMessage { files: vec![rig.upload(&lead, "a.txt", &text).await], ..new(&["vm-1"], &case) };
        rig.cloud.trouble(if what.contains("Item") { Of::Table } else { Of::S3 }, what, trouble, 3);
        let mut sent = rig.send(&lead, &message).await;
        failed += u32::from(sent.is_err());
        for _ in 0..5 {
            if sent.is_ok() {
                break;
            }
            assert_eq!(code(sent), Some(Code::StoreFault), "{case}");
            tokio::time::sleep(Duration::from_secs(1)).await;
            sent = rig.send(&lead, &message).await;
        }
        assert_eq!(sent, Ok(number), "{case}");
        assert_eq!(ears.message().await, (number, false, case.clone()));
        let kept = rig.cloud.object(&format!("record/{}/file-1", record::message_id("lead", &message.id)));
        assert!(kept == Some(text), "{case}");
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    assert!(failed > 10, "the troubles hit: {failed}");
}

/// A sweep has more entries than the queue has places. It waits, and the others' entries find a place all the same.
#[tokio::test(start_paused = true)]
async fn a_sweep_leaves_places_in_the_records_queue() {
    let rig = Rig::new().await;
    rig.recorded().await;
    rig.cloud.trouble(Of::S3, "PUT record/other", Trouble::Late(Duration::from_secs(1)), 1_000);
    let what = |ev: &str, n: u64| record::other(NOW, &json!({"ev": ev, "n": n}));
    let sweep = async {
        for n in 0..200 {
            rig.service.0.record.queue(what("sweep", n)).await;
        }
    };
    let others = async {
        for n in 0..20 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            rig.service.0.record.later(what("other", n));
        }
    };
    tokio::join!(sweep, others);
    rig.recorded().await;
    assert_eq!((rig.others("sweep").len(), rig.others("other").len(), rig.service.numbers().lost), (200, 20, 0));
}

/// What nobody waits for is written when the bucket is back; what does not fit into the queue meanwhile is counted.
#[tokio::test(start_paused = true)]
async fn the_records_queue_repeats_until_the_bucket_is_back_and_counts_what_it_loses() {
    let rig = Rig::new().await;
    rig.recorded().await;
    rig.cloud.trouble(Of::S3, "record/other", Trouble::HangUp, 30);
    let what = |n: u64| record::other(NOW, &json!({"ev": "test", "n": n}));
    for n in 0..record::QUEUE_MAX as u64 + 5 {
        rig.service.0.record.later(what(n));
    }
    assert_eq!((rig.service.numbers().waiting, rig.service.numbers().lost), (record::QUEUE_MAX, 5));
    rig.recorded().await;
    assert_eq!((rig.others("test").len(), rig.service.numbers().lost), (record::QUEUE_MAX, 5));
    // One that the bucket refuses for good is given up, and the next ones are written.
    rig.cloud.trouble(Of::S3, "record/other", Trouble::Status(403, "AccessDenied"), 8);
    rig.service.0.record.later(what(1_000));
    rig.service.0.record.later(what(1_001));
    rig.recorded().await;
    assert_eq!(rig.service.numbers().lost, 6);
    assert_eq!(rig.others("test").iter().filter(|what| what["n"].as_u64() >= Some(1_000)).count(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_orderly_end_writes_what_is_in_memory() {
    let rig = Rig::new().await;
    let vm = rig.caller("vm-1", &["lead"]).await;
    assert_eq!(code(rig.send(&vm, &new(&["lead", "vm-9"], "x")).await), Some(Code::NotAllowed));
    rig.service.refused(None, IpAddr::from([192, 0, 2, 1]), Code::TokenRefused);
    rig.service.end().await;
    assert_eq!(rig.others("refused")[0]["counts"], json!({"-": {"token_refused": 1}, "vm-1": {"not_allowed": 1}}));
    assert_eq!(rig.cloud.items("REFUSED#-")[0].1["token_refused"], json!(1));
    assert_eq!((rig.others("started").len(), rig.others("switched_on").len(), rig.others("stopped").len()), (1, 1, 1));
    assert_eq!(code(rig.service.open()), Some(Code::Off));
    assert!(!rig.log_text().contains("192.0.2"), "no address");
    // The stores are gone: the end does not wait for them longer than it may.
    let rig = Rig::new().await;
    rig.recorded().await;
    rig.cloud.trouble(Of::S3, "", Trouble::HangUp, 10_000);
    rig.service.refused(None, IpAddr::from([192, 0, 2, 1]), Code::TokenRefused);
    let began = Instant::now();
    rig.service.end().await;
    assert!(began.elapsed() <= END_LIMIT + Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_restart_writes_what_the_owner_did_under_the_same_keys() {
    let mut rig = Rig::new().await;
    rig.cloud.put("CONTROL", "NAME#bad", json!({"at": NOW - 100, "released": NOW - 50}));
    rig.cloud.put("CONTROL", "NAME#worse", json!({"at": NOW - 100, "released": 0}));
    rig.cloud.put("CONTROL", "NAME#long-ago", json!({"at": NOW - KEEP_S - 100, "released": NOW - KEEP_S - 50}));
    rig.pass(10).await;
    rig.recorded().await;
    let seen = |rig: &Rig| ["blocked", "released", "switched_on"].map(|ev| rig.others(ev).len());
    assert_eq!(seen(&rig), [2, 1, 1]);
    rig.restart().await;
    rig.recorded().await;
    assert_eq!((seen(&rig), rig.others("started").len(), rig.service.numbers().lost), ([2, 1, 1], 2, 0));
}

/// The table took the message and nobody here knows: its sender is told to send it again, and that makes up for the rest.
#[tokio::test(start_paused = true)]
async fn a_message_that_only_the_table_knows_of_gets_its_record_with_the_retry() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let mut ears = rig.listen(&vm).await;
    let message = new(&["vm-1"], "did it arrive?");
    rig.cloud.trouble(Of::Table, "TransactWriteItems", Trouble::Lost, 50);
    // The first look finds nothing, and the later ones do not come through.
    rig.cloud.trouble(Of::Table, "GetItem SEND#", Trouble::Late(Duration::ZERO), 2);
    rig.cloud.trouble(Of::Table, "GetItem SEND#", Trouble::HangUp, 100);
    assert_eq!(code(rig.send(&lead, &message).await), Some(Code::StoreFault));
    assert_eq!(rig.states("vm-1"), [(1, "stored".to_string())], "it is there");
    // Whoever listens had a look, and has it already.
    assert_eq!(ears.message().await, (1, false, "did it arrive?".into()));
    rig.recorded().await;
    assert_eq!((rig.log("message").len(), rig.record_of(&record::message_id("lead", &message.id)).len()), (0, 1));
    let mut sent = rig.send(&lead, &message).await;
    while sent.is_err() {
        tokio::time::sleep(Duration::from_secs(1)).await;
        sent = rig.send(&lead, &message).await;
    }
    assert_eq!(sent, Ok(1));
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    let kept = rig.record_of(&record::message_id("lead", &message.id));
    assert!(kept.len() == 2 && kept[1].ends_with("-stored.json"), "{kept:?}");
    assert_eq!(rig.log("message").len(), 1);
    ears.quiet().await;
}

/// The same with a listener that waits already, and with a sender that does not ask again: the receiver is told to look.
#[tokio::test(start_paused = true)]
async fn a_message_whose_answer_was_lost_wakes_its_receiver() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let mut ears = rig.listen(&vm).await;
    ears.quiet().await;
    rig.cloud.trouble(Of::Table, "TransactWriteItems", Trouble::Lost, 3);
    rig.cloud.trouble(Of::Table, "GetItem SEND#", Trouble::Late(Duration::ZERO), 2);
    rig.cloud.trouble(Of::Table, "GetItem SEND#", Trouble::HangUp, 1_000);
    assert_eq!(code(rig.send(&lead, &new(&["vm-1"], "one")).await), Some(Code::StoreFault));
    assert_eq!(ears.message().await, (1, false, "one".into()));
}

/// The relay ended right after the table took a message. The new one has a listener that saw nothing yet, and a bucket that
/// does not answer when the sender asks again.
#[tokio::test(start_paused = true)]
async fn a_retry_wakes_the_receiver_and_its_step_is_not_lost_with_the_bucket() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let mut ears = rig.listen(&vm).await;
    ears.quiet().await;
    // Another process' work, as far as this one can tell.
    let message = new(&["vm-1"], "one");
    let id = record::message_id("lead", &message.id);
    let hash = record::request_hash(&message).expect("a hash");
    let body = Body { from: "lead".into(), to: message.to.clone(), kind: message.kind, text: message.text.clone(), files: vec![], at: rig.now() };
    let sending = Sending { id: id.clone(), client_id: message.id.clone(), hash, body, re: None, per_hour: 60 };
    rig.service.0.store.send(&sending, &BTreeMap::new()).await.expect("stored");
    ears.quiet().await;
    rig.cloud.trouble(Of::S3, "-stored.json", Trouble::HangUp, 6);
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    assert!(rig.record_of(&id).is_empty(), "the bucket has nothing yet");
    assert_eq!(ears.message().await, (1, false, "one".into()));
    rig.recorded().await;
    assert!(rig.record_of(&id)[0].ends_with("-stored.json"));
}

/// Whether a number is somebody else's, was never given or does not fit the request: nobody learns which.
#[tokio::test(start_paused = true)]
async fn a_number_that_is_not_the_callers_has_one_answer() {
    let mut rig = Rig::new().await;
    let (lead, vm, third) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await, rig.caller("vm-2", &["lead"]).await);
    let message = new(&["vm-1"], "for vm-1");
    for number in 1..=3 {
        let message = if number == 1 { message.clone() } else { new(&["vm-1"], "more") };
        assert_eq!(rig.send(&lead, &message).await, Ok(number));
    }
    let handed = json!({"state": "handed"});
    let mut answers = Vec::new();
    for number in [1, 3, 4, 0, u64::MAX] {
        for route in [Route::Message(number), Route::Status(number), Route::Download(number, 1)] {
            answers.push(rig.ask(&third, route, Value::Null).await);
        }
        answers.push(rig.ask(&third, Route::Report(number), handed.clone()).await);
    }
    // The receiver asks for the states, the sender reports, and there is no file.
    answers.push(rig.ask(&vm, Route::Status(1), Value::Null).await);
    answers.push(rig.ask(&lead, Route::Report(1), handed).await);
    answers.push(rig.ask(&vm, Route::Download(1, 1), Value::Null).await);
    // An answer to a message that the writer does not have, or that is with somebody else.
    let reply = |number| NewMessage { reply_to: Some(number), ..new(&["lead"], "about that") };
    answers.push(rig.send(&third, &reply(1)).await.map(Value::from));
    answers.push(rig.send(&vm, &reply(9)).await.map(Value::from));
    // One that it has, answered to somebody who is no part of it.
    let both = rig.caller("vm-3", &["lead", "vm-1"]).await;
    assert_eq!(rig.send(&both, &new(&["vm-1"], "to vm-1")).await, Ok(1));
    answers.push(rig.send(&both, &reply(1)).await.map(Value::from));
    for answer in answers {
        assert_eq!(answer, Err(no(Code::NoSuchMessage)));
    }
    assert_eq!(rig.cloud.objects("record/").iter().filter(|key| key.ends_with("message.json")).count(), 4, "nothing was written for the last three");
    // After a restart the same request still has its first answer.
    rig.restart().await;
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    assert_eq!(rig.states("vm-1").len(), 4);
}

#[tokio::test(start_paused = true)]
async fn refusals_are_counted_and_no_fault_of_the_table_loses_them() {
    let rig = Rig::new().await;
    let vm = rig.caller("vm-1", &["lead"]).await;
    let address = IpAddr::from([192, 0, 2, 1]);
    assert_eq!(code(rig.send(&vm, &new(&["vm-9"], "x")).await), Some(Code::NotAllowed));
    rig.service.refused(None, address, Code::TokenRefused);
    rig.cloud.trouble(Of::Table, "UpdateItem REFUSED#", Trouble::HangUp, 3);
    rig.service.flush().await;
    assert_eq!((rig.cloud.items("REFUSED#-").len(), rig.cloud.items("REFUSED#vm-1").len()), (0, 0));
    rig.service.refused(None, address, Code::TokenRefused);
    // The owner switches it off: who comes is counted too.
    rig.cloud.put("CONTROL", "SWITCH", json!({"on": false, "at": rig.now()}));
    rig.pass(11).await;
    assert_eq!(code(rig.service.open()), Some(Code::Off));
    rig.service.flush().await;
    let of = |name: &str| rig.cloud.items(&format!("REFUSED#{name}")).first().map(|(_, item)| item.clone()).unwrap_or_default();
    assert_eq!((&of("-")["token_refused"], &of("-")["off"], &of("vm-1")["not_allowed"]), (&json!(2), &json!(1), &json!(1)));
}
