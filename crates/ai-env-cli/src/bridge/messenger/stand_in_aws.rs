//! DynamoDB, CloudWatch and S3 with the messenger's three copies in them, for the commands that only read. The record and the
//! log's lines are made by the relay's own functions, the table's entries as `ai-env-relay`'s store writes them.
use super::aws::{Aws, Bucket, Logs, Table};
use super::stand_in::server::{of_host, Answer, Asked, Server};
use crate::bridge::identity::EnvKey;
use crate::bridge::tls;
use crate::temp_values::{aws_key_id, aws_secret};
use crate::wire::time::{rfc3339_utc_ms, unix_now};
use ai_env_messenger::wire::{Kind, NewMessage, State};
use ai_env_relay::messenger::record::{self, Entered};
use ai_env_relay::messenger::store::{Body, Entry, Kept, Placed, Side};
use base64::Engine as _;
use rustls_pki_types::CertificateDer;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

const TABLE: &str = "ai-env-messenger";
const ACCOUNT: &str = "123456789012";
const BUCKET: &str = "ai-env-messenger-123456789012";

/// An object of the bucket.
#[derive(Clone)]
pub(crate) struct Object {
    pub(crate) bytes: Vec<u8>,
    pub(crate) modified: u64,
    /// What S3 says of it, if it is not the truth.
    pub(crate) says: Option<String>,
}

/// What is in the three services.
#[derive(Default, Clone)]
pub(crate) struct Copies {
    /// By `pk` and `sk`, without these two.
    pub(crate) table: BTreeMap<(String, String), Value>,
    /// Unix milliseconds and the line.
    pub(crate) log: Vec<(u64, String)>,
    pub(crate) bucket: BTreeMap<String, Object>,
}

pub(crate) fn text(s: &str) -> Value {
    json!({"S": s})
}

pub(crate) fn number(n: u64) -> Value {
    json!({"N": n.to_string()})
}

/// An entry of the table, to change it.
pub(crate) fn item<'a>(copies: &'a mut Copies, pk: &str, sk: &str) -> &'a mut Value {
    copies.table.get_mut(&(pk.to_string(), sk.to_string())).unwrap()
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl Copies {
    pub(crate) fn put(&mut self, pk: &str, sk: &str, item: Value) {
        self.table.insert((pk.to_string(), sk.to_string()), item);
    }

    fn record(&mut self, at: u64, entered: Entered) {
        self.bucket.insert(entered.key, Object { bytes: entered.bytes.to_vec(), modified: at, says: None });
    }

    /// A line of the log, as the relay writes it.
    pub(crate) fn line(&mut self, at: u64, ev: &str, rest: Value) {
        let line = record::line(SystemTime::UNIX_EPOCH + Duration::from_secs(at), ev, rest);
        self.log.push((at * 1_000, Value::Object(line).to_string()));
    }

    /// The names of `NAMES`, whose oldest waiting message has the number `low`.
    pub(crate) fn name(&mut self, name: &str, low: u64) {
        self.put("NAMES", name, json!({"next": number(100), "start": number(1), "low": number(low), "iat": number(1), "jti": text("j"), "exp": number(2), "fresh": text(""), "ttl": number(3)}));
    }

    /// A message that `from` sent at `at` as its `numbers.0`, stored in all three copies. Its id.
    pub(crate) fn message(&mut self, at: u64, from: (&str, u64), to: &[(&str, u64)], words: &str, files: &[&[u8]]) -> String {
        let new = NewMessage { id: format!("{at}-{}", from.1), to: to.iter().map(|(name, _)| name.to_string()).collect(), kind: Kind::Text, text: words.to_string(), reply_to: None, files: Vec::new() };
        let id = record::message_id(from.0, &new.id);
        let kept: Vec<Kept> = files.iter().zip(1..).map(|(bytes, k)| Kept { name: format!("notes {k}.txt"), size: bytes.len() as u64, sha256: sha256(bytes), key: record::file_key(&id, k), version: "v".to_string() }).collect();
        for (file, bytes) in kept.iter().zip(files) {
            self.bucket.insert(file.key.clone(), Object { bytes: bytes.to_vec(), modified: at, says: None });
        }
        self.record(at, record::message(&id, from.0, &new, &kept).unwrap());
        let placed = Placed { id: id.clone(), number: from.1, at, to: to.iter().map(|(name, n)| (name.to_string(), *n)).collect() };
        self.record(at, record::stored(from.0, &placed));

        let file = |f: &Kept| json!({"M": {"name": text(&f.name), "size": number(f.size), "sha256": text(&f.sha256), "key": text(&f.key), "version": text(&f.version)}});
        let ttl = number(at + 2_592_000);
        let names: Vec<Value> = new.to.iter().map(|to| text(to)).collect();
        let files: Vec<Value> = kept.iter().map(file).collect();
        self.put(&format!("MSG#{id}"), "BODY", json!({"from": text(from.0), "to": {"L": names}, "kind": text("text"), "text": text(words), "files": {"L": files}, "at": number(at), "ttl": ttl}));
        let entry = |dir: &str| json!({"dir": text(dir), "id": text(&id), "from": text(from.0), "kind": text("text"), "size": number(words.len() as u64), "json": number(words.len() as u64 + 2), "files": number(kept.len() as u64), "at": number(at), "ttl": ttl});
        let mut own = entry("out");
        own["to"] = json!({"L": to.iter().map(|(name, n)| json!({"M": {"name": text(name), "n": number(*n)}})).collect::<Vec<_>>()});
        self.put(&format!("BOX#{}", from.0), &format!("N#{:012}", from.1), own);
        for (name, n) in to {
            let mut theirs = entry("in");
            for (field, value) in [("n", number(from.1)), ("state", text("stored")), ("since", number(at)), ("handed", json!({"BOOL": false}))] {
                theirs[field] = value;
            }
            self.put(&format!("BOX#{name}"), &format!("N#{n:012}"), theirs);
        }
        let body = Body { from: from.0.to_string(), to: new.to, kind: Kind::Text, text: words.to_string(), files: kept, at };
        self.line(at, "message", record::message_line(&placed, body));
        id
    }

    fn entry(id: &str, number: u64, state: State, since: u64) -> Entry {
        Entry { number, side: Side::In, id: id.to_string(), from: String::new(), to: Vec::new(), kind: Kind::Text, size: 0, json: 0, files: 0, re: None, state, since, at: 0, handed: true }
    }

    /// The receiver's entry `name`, `n` becomes `state` at `since`, in all three copies.
    pub(crate) fn step(&mut self, id: &str, name: &str, n: u64, state: State, since: u64) {
        let word = record::state_word(state);
        let entry = self.table.get_mut(&(format!("BOX#{name}"), format!("N#{n:012}"))).unwrap();
        (entry["state"], entry["since"]) = (text(word), number(since));
        self.record(since, record::step(name, &Copies::entry(id, n, state, since)));
        self.line(since, "step", json!({"id": id, "name": name, "number": n, "state": word, "since": since}));
    }

    /// `name` got a link for file `k`: only the record and the log know it.
    pub(crate) fn fetched(&mut self, id: &str, name: &str, n: u64, k: u32, at: u64) {
        self.record(at, record::fetched(name, &Copies::entry(id, n, State::Handed, at), k, at));
        self.line(at + 1, "fetched", json!({"id": id, "name": name, "number": n, "file": k}));
    }

    /// The key of a step's object.
    pub(crate) fn step_key(id: &str, name: &str, n: u64, state: State, since: u64) -> String {
        record::step(name, &Copies::entry(id, n, state, since)).key
    }
}

/// An answer other than the services', for a request that a test chooses.
pub(crate) type Odd = Box<dyn Fn(&'static str, &Asked) -> Option<Answer> + Send + Sync>;

/// The three services, with small pages.
pub(crate) struct Cloud {
    /// They can change between two questions.
    pub(crate) copies: Arc<Mutex<Copies>>,
    odd: Arc<Mutex<Option<Odd>>>,
    pub(crate) dynamo: Server,
    pub(crate) logs: Server,
    pub(crate) s3: Server,
    pub(crate) id: String,
    pub(crate) secret: String,
}

impl Cloud {
    pub(crate) async fn with(copies: Copies) -> Cloud {
        let (copies, odd) = (Arc::new(Mutex::new(copies)), Arc::new(Mutex::new(None::<Odd>)));
        let serve = |service: &'static str, answer: fn(&Copies, &Asked) -> Answer| {
            let (copies, odd) = (copies.clone(), odd.clone());
            move |_: usize, asked: &Asked| odd.lock().unwrap().as_ref().and_then(|odd| odd(service, asked)).unwrap_or_else(|| answer(&copies.lock().unwrap(), asked))
        };
        let provider = rustls::crypto::aws_lc_rs::default_provider;
        let dynamo = Server::start(of_host("dynamodb.eu-central-1.amazonaws.com"), provider(), serve("table", of_table)).await;
        let logs = Server::start(of_host("logs.eu-central-1.amazonaws.com"), provider(), serve("logs", of_logs)).await;
        let s3 = Server::start(of_host(&crate::wire::s3::bucket_host(BUCKET)), provider(), serve("s3", of_s3)).await;
        Cloud { copies, odd, dynamo, logs, s3, id: aws_key_id(), secret: aws_secret() }
    }

    /// From now on `odd` is asked first.
    pub(crate) fn odd(&self, odd: impl Fn(&'static str, &Asked) -> Option<Answer> + Send + Sync + 'static) {
        *self.odd.lock().unwrap() = Some(Box::new(odd));
    }

    fn aws(&self, server: &Server, host: &str) -> Aws {
        let key = EnvKey::new(self.id.clone(), Zeroizing::new(self.secret.clone())).unwrap();
        Aws { http: tls::aws_client_at(CertificateDer::from(server.authority.clone()), host, server.address), key }
    }

    pub(crate) fn table(&self) -> Table {
        Table { name: TABLE.to_string(), aws: self.aws(&self.dynamo, "dynamodb.eu-central-1.amazonaws.com") }
    }

    pub(crate) fn logs(&self) -> Logs {
        Logs { aws: self.aws(&self.logs, "logs.eu-central-1.amazonaws.com") }
    }

    pub(crate) fn bucket(&self) -> Bucket {
        Bucket { name: BUCKET.to_string(), account: ACCOUNT.to_string(), aws: self.aws(&self.s3, &crate::wire::s3::bucket_host(BUCKET)) }
    }
}

fn ok(body: &Value) -> Answer {
    Answer::Whole(200, vec![("date", super::stand_in::server::date(unix_now()))], body.to_string().into_bytes())
}

/// GetItem, and Query with 2 entries a page.
fn of_table(copies: &Copies, asked: &Asked) -> Answer {
    let ask = asked.json();
    assert_eq!(ask["TableName"], TABLE);
    let item = |((pk, sk), item): (&(String, String), &Value)| {
        let mut item = item.clone();
        (item["pk"], item["sk"]) = (text(pk), text(sk));
        item
    };
    match asked.header("x-amz-target") {
        Some("DynamoDB_20120810.GetItem") => {
            let key = |name: &str| ask["Key"][name]["S"].as_str().unwrap().to_string();
            ok(&copies.table.get_key_value(&(key("pk"), key("sk"))).map_or(json!({}), |found| json!({"Item": item(found)})))
        }
        Some("DynamoDB_20120810.Query") => {
            let value = |name: &str| ask["ExpressionAttributeValues"][name]["S"].as_str();
            let has_from = ask["KeyConditionExpression"] == "pk = :pk AND sk >= :from";
            assert!((has_from || ask["KeyConditionExpression"] == "pk = :pk") && has_from == value(":from").is_some(), "{ask}");
            let mut found: Vec<Value> = copies.table.iter().filter(|((pk, sk), _)| Some(pk.as_str()) == value(":pk") && sk.as_str() >= value(":from").unwrap_or_default()).map(item).collect();
            if ask["ScanIndexForward"] == false {
                found.reverse();
            }
            let after = ask["ExclusiveStartKey"]["sk"].as_object().map_or(0, |last| found.iter().position(|item| item["sk"].as_object() == Some(last)).unwrap() + 1);
            let page: Vec<Value> = found[after..].iter().take(2).cloned().collect();
            let mut answer = json!({"Items": page, "Count": page.len()});
            if after + 2 < found.len() {
                let last = page.last().unwrap();
                answer["LastEvaluatedKey"] = json!({"pk": last["pk"], "sk": last["sk"]});
            }
            ok(&answer)
        }
        other => panic!("not a read: {other:?}"),
    }
}

/// FilterLogEvents with 2 entries a page.
fn of_logs(copies: &Copies, asked: &Asked) -> Answer {
    assert_eq!((asked.header("x-amz-target"), asked.header("content-type")), (Some("Logs_20140328.FilterLogEvents"), Some("application/x-amz-json-1.1")));
    let ask = asked.json();
    let mut found: Vec<&(u64, String)> = copies.log.iter().filter(|(at, _)| *at >= ask["startTime"].as_u64().unwrap()).collect();
    found.sort_by_key(|(at, _)| *at);
    let after = ask["nextToken"].as_str().map_or(0, |token| token.parse().unwrap());
    let events: Vec<Value> = found.iter().skip(after).take(2).zip(after..).map(|((at, line), k)| json!({"timestamp": at, "message": line, "eventId": k.to_string(), "logStreamName": "s", "ingestionTime": at})).collect();
    let mut answer = json!({"events": events, "searchedLogStreams": []});
    if after + 2 < found.len() {
        answer["nextToken"] = (after + 2).to_string().into();
    }
    ok(&answer)
}

/// The answer to a HEAD: with the length of a body that does not come.
pub(crate) fn head_of(object: &Object) -> Answer {
    let hash = object.says.clone().unwrap_or_else(|| base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&object.bytes)));
    Answer::Raw(format!("HTTP/1.1 200 X\r\ncontent-length: {}\r\nx-amz-checksum-sha256: {hash}\r\n\r\n", object.bytes.len()).into_bytes())
}

/// ListObjectsV2 with 3 objects a page, GetObject and HeadObject.
fn of_s3(copies: &Copies, asked: &Asked) -> Answer {
    assert_eq!(asked.header("x-amz-expected-bucket-owner"), Some(ACCOUNT));
    let (method, target) = asked.line.split_once(' ').unwrap();
    if let Some(query) = target.strip_prefix("/?") {
        let value = |name: &str| query.split('&').find_map(|part| part.strip_prefix(name)).map(|v| v.replace("%2F", "/"));
        assert!(method == "GET" && value("list-type=").as_deref() == Some("2"), "{}", asked.line);
        let (prefix, after) = (value("prefix=").unwrap(), value("start-after=").unwrap_or_default());
        let found: Vec<(&String, &Object)> = copies.bucket.iter().filter(|(key, _)| key.starts_with(&prefix) && **key > after).collect();
        let one = |(key, o): &(&String, &Object)| format!("<Contents><Key>{key}</Key><LastModified>{}</LastModified><ETag>&quot;e&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>", rfc3339_utc_ms(o.modified * 1_000), o.bytes.len());
        let page: String = found.iter().take(3).map(one).collect();
        let xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{BUCKET}</Name><Prefix>{prefix}</Prefix><IsTruncated>{}</IsTruncated>{page}</ListBucketResult>", found.len() > 3);
        return Answer::Whole(200, Vec::new(), xml.into_bytes());
    }
    let found = copies.bucket.get(target.strip_prefix('/').unwrap());
    match (method, found) {
        ("GET", Some(o)) => Answer::Whole(200, Vec::new(), o.bytes.clone()),
        ("GET", None) => Answer::Whole(404, Vec::new(), b"<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>".to_vec()),
        ("HEAD", Some(o)) => {
            assert_eq!(asked.header("x-amz-checksum-mode"), Some("ENABLED"));
            head_of(o)
        }
        ("HEAD", None) => Answer::Whole(404, Vec::new(), Vec::new()),
        _ => panic!("not a read: {}", asked.line),
    }
}
