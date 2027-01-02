//! The calls against the stand-ins for S3 and DynamoDB (`tests/common/aws.rs`), which know the services' rules: that what
//! the client asks is understood, and what each trouble leaves behind.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use super::dynamo::{Item, Key, NotWritten, Page, Query, Value, When, Write};
use super::s3::Put;
use super::script::{pass, until, At, NOW};
use super::s3::Bucket;
use super::{Aws, Fault, Place};
use crate::serve::Clock;
use crate::test_aws::{Cloud, Service, Trouble, BUCKET, REGION, TABLE};

struct Rig {
    cloud: Cloud,
    aws: Aws,
    clock: Arc<At>,
    dir: tempfile::TempDir,
}

impl Rig {
    async fn new() -> Rig {
        let cloud = Cloud::start().await;
        cloud.set_now(NOW);
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(At(AtomicU64::new(NOW)));
        let place = Place { region: REGION.into(), table: TABLE.into(), bucket: BUCKET.into(), file: dir.path().join("aws.json") };
        let aws = Aws::trusting(place, Arc::clone(&clock) as Arc<dyn Clock>, cloud.roots(), cloud.port()).unwrap();
        let rig = Rig { cloud, aws, clock, dir };
        rig.keys();
        rig
    }

    fn keys(&self) {
        std::fs::write(self.dir.path().join("aws.json"), self.cloud.keys_file(3_600)).unwrap();
        self.aws.refresh().unwrap();
    }

    fn trouble(&self, service: Service, what: &str, trouble: &Trouble, times: u32) {
        self.cloud.trouble(service, what, trouble.clone(), times);
    }

    /// Nothing that the client asks for may be refused for its form.
    fn all_understood(&self) {
        let refused = self.cloud.refused();
        assert!(!refused.iter().any(|r| ["ValidationException", "Signature", "NotImplemented", "Serialization", " 501 "].iter().any(|word| r.contains(word))), "{refused:?}");
    }
}

fn text(text: &str) -> Value {
    Value::S(text.into())
}

fn key(sk: &str) -> Key {
    Key { pk: "A".into(), sk: sk.into() }
}

fn item(sk: &str, n: u64) -> Item {
    [("pk".to_string(), text("A")), ("sk".to_string(), text(sk)), ("size".to_string(), Value::N(n))].into()
}

fn put(sk: &str, n: u64, when: Vec<When>) -> Write {
    Write::Put { item: item(sk, n), when }
}

fn set(sk: &str, n: u64, when: Vec<When>) -> Write {
    Write::Update { key: key(sk), set: vec![("size", Value::N(n))], remove: vec!["state"], when }
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(super::sha256(bytes))
}

/// Brings `bytes`, which were announced as `file`: whether that is there now.
async fn bring(bucket: &Bucket, key: &str, file: &[u8], bytes: &[u8]) -> Result<bool, Fault> {
    let mut upload = bucket.upload(key, file.len() as u64, &hash(file)).await?;
    for piece in bytes.chunks(65_536) {
        if !upload.piece(Bytes::copy_from_slice(piece)).await {
            break;
        }
    }
    bucket.uploaded(upload, key, &hash(file)).await
}

/// All of an object, or what came before the fault.
async fn fetch(bucket: &Bucket, key: &str, version: &str, size: usize) -> (Vec<u8>, Option<Fault>) {
    let mut bytes = Vec::new();
    let mut download = match bucket.download(key, version, size as u64).await {
        Ok(download) => download,
        Err(fault) => return (bytes, Some(fault)),
    };
    loop {
        match download.next().await {
            Ok(Some(piece)) => bytes.extend_from_slice(&piece),
            Ok(None) => return (bytes, None),
            Err(fault) => return (bytes, Some(fault)),
        }
    }
}

#[tokio::test]
async fn the_table_understands_every_call() {
    let rig = Rig::new().await;
    let table = rig.aws.table();
    assert_eq!(table.get(&key("1")).await, Ok(None));
    assert_eq!(table.write(put("1", 1, vec![When::New])).await, Ok(()));
    assert_eq!(table.write(put("1", 2, vec![When::New])).await, Err(NotWritten::Lost(vec![0])));
    assert_eq!(table.write(set("1", 2, vec![When::There, When::Is("size", Value::N(1)), When::Lacks("state")])).await, Ok(()));
    assert_eq!(table.write(set("1", 3, vec![When::Is("size", Value::N(1))])).await, Err(NotWritten::Lost(vec![0])));
    assert_eq!(table.write(set("2", 3, vec![When::There])).await, Err(NotWritten::Lost(vec![0])));
    assert_eq!(table.write(Write::Update { key: key("2"), set: vec![], remove: vec![], when: vec![When::Lacks("size")] }).await, Ok(()), "an item with its key alone");
    assert_eq!(table.get(&key("1")).await, Ok(Some(item("1", 2))));
    // Two writes of three do not hold: nothing of the list is written.
    let list = vec![put("3", 3, vec![When::New]), set("1", 9, vec![When::Is("size", Value::N(1))]), put("2", 9, vec![When::New])];
    assert_eq!(table.write_all(list).await, Err(NotWritten::Lost(vec![1, 2])));
    assert_eq!(table.get(&key("3")).await, Ok(None));
    assert_eq!(table.write_all(vec![put("3", 3, vec![When::New]), set("1", 9, vec![When::Is("size", Value::N(2))])]).await, Ok(()));
    let ask = Query { pk: "A".into(), from: "1".into(), to: "3".into(), backwards: false, limit: 2 };
    let numbers = |page: Page| (page.items.iter().map(|item| item.get("size").cloned()).collect::<Vec<_>>(), page.more);
    let (one, three) = (Some(Value::N(9)), Some(Value::N(3)));
    assert_eq!(numbers(table.query(&ask).await.unwrap()), (vec![one.clone(), None], true));
    assert_eq!(numbers(table.query(&Query { limit: 9, ..ask.clone() }).await.unwrap()), (vec![one.clone(), None, three.clone()], false));
    assert_eq!(numbers(table.query(&Query { backwards: true, from: "2".into(), limit: 9, ..ask.clone() }).await.unwrap()), (vec![three, None], false));
    assert_eq!(numbers(table.query(&Query { from: "4".into(), to: "5".into(), ..ask }).await.unwrap()), (vec![], false));
    rig.all_understood();
    assert!(!rig.cloud.calls().iter().any(|call| call.ends_with(" eventual")), "every read is a consistent one");
    assert_eq!(table.write_all(vec![put("1", 1, vec![]), set("1", 1, vec![])]).await, Err(NotWritten::Fault(Fault::Refused("ValidationException".into()))), "twice the same item");
}

/// The service may end a page before the limit, wherever it wants.
#[tokio::test]
async fn a_long_query_takes_as_many_pages_as_the_service_makes_of_it() {
    let rig = Rig::new().await;
    let table = rig.aws.table();
    for n in 0..20 {
        table.write(Write::Put { item: item(&format!("{n:02}"), n), when: vec![When::New] }).await.unwrap();
    }
    let ask = Query { pk: "A".into(), from: "00".into(), to: "99".into(), backwards: true, limit: 18 };
    let before = rig.cloud.calls().len();
    rig.trouble(Service::Table, "Query", &Trouble::ShortPage(3), 1);
    rig.trouble(Service::Table, "Query", &Trouble::ShortPage(7), 2);
    let page = table.query(&ask).await.unwrap();
    let numbers: Vec<Value> = page.items.iter().map(|item| item["size"].clone()).collect();
    assert_eq!((numbers, page.more), ((2..20).rev().map(Value::N).collect(), true));
    assert_eq!(rig.cloud.calls().len() - before, 4, "3, 7, 7 and 1");
    rig.all_understood();
}

/// What a trouble leaves behind: the answer to the caller, and whether the write is there.
#[tokio::test]
async fn a_write_says_yes_only_when_it_is_there_and_lost_only_when_it_is_not() {
    let once = [
        // Nothing was done the first time, and the repeat does it.
        (Trouble::Status(500, "InternalServerError"), Ok(())),
        (Trouble::HangUp, Ok(())),
        (Trouble::Throttle, Ok(())),
        // It was done, and the repeat finds its own work.
        (Trouble::Lost, Err(NotWritten::Fault(Fault::Unavailable))),
        (Trouble::Cut, Err(NotWritten::Fault(Fault::Unavailable))),
        // Not DynamoDB's words: no proof.
        (Trouble::Garbage, Err(NotWritten::Fault(Fault::Unavailable))),
        (Trouble::Huge, Err(NotWritten::Fault(Fault::Unavailable))),
        (Trouble::Conflict, Err(NotWritten::Conflict)),
        (Trouble::Status(400, "ValidationException"), Err(NotWritten::Fault(Fault::Refused("ValidationException".into())))),
    ];
    let rig = Rig::new().await;
    let table = rig.aws.table();
    for (n, (trouble, expected)) in once.iter().enumerate() {
        let (one, two) = (format!("one-{n}"), format!("two-{n}"));
        rig.trouble(Service::Table, "PutItem", trouble, 1);
        assert_eq!(table.write(put(&one, 1, vec![When::New])).await, *expected, "{trouble:?}");
        rig.trouble(Service::Table, "TransactWriteItems", trouble, 1);
        let all = table.write_all(vec![put(&two, 1, vec![When::New]), set("sum", n as u64, vec![])]).await;
        // The token makes the repeat of a transaction the same one.
        let token = matches!(trouble, Trouble::Lost | Trouble::Cut);
        assert_eq!(all, if token { Ok(()) } else { expected.clone() }, "{trouble:?}");
        let there = [table.get(&key(&one)).await.unwrap().is_some(), table.get(&key(&two)).await.unwrap().is_some()];
        let done = expected.is_ok() || token;
        assert_eq!(there, [done, done], "{trouble:?}");
    }
    // Three times is too often, whatever became of it.
    for (n, (trouble, done)) in [(Trouble::Status(503, "ServiceUnavailable"), false), (Trouble::HangUp, false), (Trouble::Throttle, false), (Trouble::Lost, true)].into_iter().enumerate() {
        let sk = format!("three-{n}");
        rig.trouble(Service::Table, "TransactWriteItems", &trouble, 3);
        assert_eq!(table.write_all(vec![put(&sk, 1, vec![When::New])]).await, Err(NotWritten::Fault(Fault::Unavailable)), "{trouble:?}");
        assert_eq!(table.get(&key(&sk)).await.unwrap().is_some(), done, "{trouble:?}");
    }
}

#[tokio::test]
async fn a_read_of_the_table_repeats_and_takes_no_nonsense() {
    let rig = Rig::new().await;
    let table = rig.aws.table();
    table.write(put("1", 1, vec![])).await.unwrap();
    let ask = Query { pk: "A".into(), from: "1".into(), to: "2".into(), backwards: false, limit: 1 };
    for (trouble, fault) in [
        (Trouble::Status(500, "InternalServerError"), None),
        (Trouble::HangUp, None),
        (Trouble::Lost, None),
        (Trouble::Cut, None),
        (Trouble::Throttle, None),
        (Trouble::Garbage, Some(Fault::Malformed)),
        (Trouble::Huge, Some(Fault::Malformed)),
    ] {
        rig.trouble(Service::Table, "GetItem", &trouble, 2);
        rig.trouble(Service::Table, "Query", &trouble, 2);
        let (one, page) = (table.get(&key("1")).await, table.query(&ask).await);
        let good = (Ok(Some(item("1", 1))), Ok(Page { items: vec![item("1", 1)], more: true }));
        assert_eq!((one, page), fault.map_or(good, |fault| (Err(fault.clone()), Err(fault))), "{trouble:?}");
        // Whatever of the two a fault did not use up.
        while rig.aws.table().get(&key("1")).await.is_err() || rig.aws.table().query(&ask).await.is_err() {}
    }
}

#[tokio::test]
async fn the_bucket_understands_every_call() {
    let rig = Rig::new().await;
    let (bucket, file) = (rig.aws.bucket(), (0..200_000u32).map(|n| (n % 251) as u8).collect::<Vec<_>>());
    assert_eq!(bucket.head("upload/a/1").await, Ok(None));
    // It takes the bytes that were announced only, and only once.
    assert_eq!(bring(&bucket, "upload/a/1", &file, &vec![0; file.len()]).await, Ok(false));
    assert_eq!(bucket.head("upload/a/1").await, Ok(None));
    assert_eq!(bring(&bucket, "upload/a/1", &file, &file).await, Ok(true), "{:?}", rig.cloud.refused());
    assert_eq!(bring(&bucket, "upload/a/1", &file, &file).await, Ok(true));
    assert_eq!(bring(&bucket, "upload/a/1", b"other", b"other").await, Ok(false));
    assert_eq!(rig.cloud.refused().iter().filter(|r| r.contains("412")).count(), 2, "{:?}", rig.cloud.refused());
    let head = bucket.head("upload/a/1").await.unwrap().unwrap();
    assert_eq!((head.size, head.sha256.as_deref()), (200_000, Some(hash(&file).as_str())));
    assert!(fetch(&bucket, "upload/a/1", &head.version, file.len()).await == (file.clone(), None));
    assert_eq!(fetch(&bucket, "upload/a/1", &head.version, file.len() - 1).await, (vec![], Some(Fault::Malformed)), "another size");
    assert_eq!(fetch(&bucket, "upload/a/1", "another", file.len()).await, (vec![], Some(Fault::Refused("NoSuchVersion".into()))));
    let (put, version) = bucket.copy("upload/a/1", &head.version, "record/x/file-1", &hash(&file)).await.unwrap();
    let copy = bucket.head("record/x/file-1").await.unwrap().unwrap();
    assert_eq!((put, version.as_str(), copy.sha256), (Put::Written, copy.version.as_str(), head.sha256.clone()));
    assert_eq!(bucket.copy("upload/a/1", &head.version, "record/x/file-1", &hash(&file)).await, Ok((Put::Same, version.clone())));
    assert!(fetch(&bucket, "record/x/file-1", &version, file.len()).await == (file, None));
    let text = Bytes::from_static(b"{}");
    assert_eq!(bucket.put("record/x/message.json", text.clone(), "application/json").await, Ok(Put::Written));
    assert_eq!(bucket.put("record/x/message.json", text, "application/json").await, Ok(Put::Same));
    assert_eq!(bucket.put("record/x/message.json", Bytes::new(), "application/json").await, Ok(Put::Other));
    assert_eq!(bucket.put("record/x/empty", Bytes::new(), "text/plain").await, Ok(Put::Written));
    assert_eq!(bucket.put("elsewhere", Bytes::new(), "text/plain").await, Err(Fault::Refused("AccessDenied".into())));
    assert_eq!(bring(&bucket, "elsewhere", b"file", b"file").await, Err(Fault::Refused("AccessDenied".into())));
    rig.all_understood();
}

#[tokio::test]
async fn a_put_and_a_copy_come_to_the_same_end_through_every_trouble() {
    let rig = Rig::new().await;
    let bucket = rig.aws.bucket();
    bucket.put("record/source", Bytes::from_static(b"file"), "text/plain").await.unwrap();
    let source = bucket.head("record/source").await.unwrap().unwrap();
    let good = |put| Ok(put);
    for (n, (trouble, expected)) in [
        (Trouble::Status(500, "InternalError"), good(Put::Written)),
        (Trouble::Status(409, "ConditionalRequestConflict"), good(Put::Written)),
        (Trouble::Throttle, good(Put::Written)),
        (Trouble::HangUp, good(Put::Written)),
        (Trouble::Lost, good(Put::Same)),
        (Trouble::Garbage, Err(Fault::Malformed)),
        (Trouble::Huge, Err(Fault::Malformed)),
        (Trouble::Status(403, "AccessDenied"), Err(Fault::Refused("AccessDenied".into()))),
    ]
    .into_iter()
    .enumerate()
    {
        rig.trouble(Service::S3, "S3 PUT", &trouble, 1);
        assert_eq!(bucket.put(&format!("record/put-{n}"), Bytes::from_static(b"file"), "text/plain").await, expected, "{trouble:?}");
        rig.trouble(Service::S3, "S3 COPY", &trouble, 1);
        let to = format!("record/copy-{n}");
        let copy = bucket.copy("record/source", &source.version, &to, &hash(b"file")).await;
        assert_eq!(copy.clone().map(|(put, _)| put), expected, "{trouble:?}");
        if let Ok((_, version)) = copy {
            assert_eq!(bucket.head(&to).await.unwrap().unwrap().version, version, "{trouble:?}");
        }
    }
    rig.trouble(Service::S3, "S3 COPY", &Trouble::Status(200, "InternalError"), 2);
    let copy = bucket.copy("record/source", &source.version, "record/late", &hash(b"file")).await;
    assert_eq!(copy.map(|(put, _)| put), Ok(Put::Written), "an error behind a good status");
    rig.trouble(Service::S3, "S3 COPY", &Trouble::Cut, 1);
    let copy = bucket.copy("record/source", &source.version, "record/cut", &hash(b"file")).await;
    assert_eq!(copy.map(|(put, _)| put), Ok(Put::Same), "half an answer");
    assert_eq!(bucket.copy("record/source", "another", "record/none", &hash(b"file")).await, Err(Fault::Refused("NoSuchVersion".into())));
}

/// A file is moved once: what goes wrong is said, and nothing is tried again. What S3 has afterwards is a whole file or none.
#[tokio::test]
async fn a_file_on_its_way_meets_every_trouble_once() {
    let rig = Rig::new().await;
    let (bucket, file) = (rig.aws.bucket(), vec![7; 300_000]);
    bucket.put("record/source", file.clone().into(), "text/plain").await.unwrap();
    let version = bucket.head("record/source").await.unwrap().unwrap().version;
    let denied = || Fault::Refused("AccessDenied".into());
    for (n, (trouble, up, down)) in [
        (Trouble::Status(500, "InternalError"), Err(Fault::Unavailable), (0, Some(Fault::Unavailable))),
        (Trouble::Status(403, "AccessDenied"), Err(denied()), (0, Some(denied()))),
        (Trouble::Early(500, "InternalError"), Err(Fault::Unavailable), (0, Some(Fault::Unavailable))),
        (Trouble::Early(403, "AccessDenied"), Err(denied()), (0, Some(denied()))),
        (Trouble::Throttle, Err(Fault::Unavailable), (0, Some(Fault::Unavailable))),
        (Trouble::HangUp, Err(Fault::Unavailable), (0, Some(Fault::Unavailable))),
        // The file is there, and the next try finds it.
        (Trouble::Lost, Err(Fault::Unavailable), (0, Some(Fault::Unavailable))),
        (Trouble::Garbage, Err(Fault::Malformed), (0, Some(Fault::Malformed))),
        (Trouble::Huge, Err(Fault::Malformed), (0, Some(Fault::Malformed))),
        (Trouble::Cut, Ok(true), (150_000, Some(Fault::Unavailable))),
    ]
    .into_iter()
    .enumerate()
    {
        let (key, before) = (format!("upload/a/{n}"), rig.cloud.calls().len());
        rig.trouble(Service::S3, "S3 PUT", &trouble, 1);
        assert_eq!(bring(&bucket, &key, &file, &file).await, up, "{trouble:?}");
        rig.trouble(Service::S3, "S3 GET", &trouble, 1);
        let (bytes, fault) = fetch(&bucket, "record/source", &version, file.len()).await;
        assert_eq!((bytes.len(), fault), down, "{trouble:?}");
        assert_eq!(rig.cloud.calls().len() - before, 2, "{trouble:?}: one try each");
        assert_eq!(bring(&bucket, &key, &file, &file).await, Ok(true), "{trouble:?}");
        assert!(rig.cloud.object(&key).unwrap() == file);
    }
    rig.all_understood();
}

/// The stand-in ends the keys at the time in the file; the client a minute before.
#[tokio::test]
async fn new_keys_are_used_as_soon_as_they_are_read() {
    let rig = Rig::new().await;
    for minute in [59, 118, 177] {
        rig.clock.0.store(NOW + minute * 60, Ordering::SeqCst);
        rig.cloud.set_now(NOW + minute * 60);
        assert_eq!(rig.aws.table().get(&key("1")).await, Err(Fault::NoKeys), "minute {minute}");
        rig.keys();
        assert_eq!(rig.aws.table().get(&key("1")).await, Ok(None), "minute {minute}");
        rig.clock.0.store(NOW + minute * 60 + 3_540, Ordering::SeqCst);
        assert_eq!(rig.aws.keys_until(), None);
    }
}

/// The answer is late by more than a try's time: the work was done, and the repeats say so.
#[tokio::test]
async fn an_answer_that_comes_too_late_counts_as_none() {
    let rig = Rig::new().await;
    rig.trouble(Service::Table, "TransactWriteItems", &Trouble::Late(Duration::from_secs(11)), 1);
    let table = rig.aws.table();
    let call = tokio::spawn(async move { table.write_all(vec![put("1", 1, vec![When::New])]).await });
    until("the first try", || !rig.cloud.items("A").is_empty()).await;
    pass(Duration::from_secs(10)).await;
    pass(Duration::from_secs(1)).await;
    assert_eq!(call.await.unwrap(), Ok(()));
    assert_eq!(rig.cloud.calls().len(), 2);
}

/// Twelve calls at once, to both services.
#[tokio::test]
async fn many_calls_share_four_connections() {
    let rig = Rig::new().await;
    let mut calls = tokio::task::JoinSet::new();
    for n in 0..12 {
        let (table, bucket) = (rig.aws.table(), rig.aws.bucket());
        calls.spawn(async move {
            for m in 0..4 {
                table.write(put(&format!("{n}-{m}"), 1, vec![When::New])).await.unwrap();
                assert_eq!(bucket.put(&format!("record/{n}-{m}"), Bytes::from_static(b"x"), "text/plain").await, Ok(Put::Written));
            }
        });
    }
    calls.join_all().await;
    assert_eq!(rig.cloud.items("A").len(), 48);
    let (_, most) = rig.cloud.connections();
    assert!(most <= 4, "{most} connections at once");
    rig.all_understood();
}
