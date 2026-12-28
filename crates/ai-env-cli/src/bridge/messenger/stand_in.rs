//! For the messenger's tests: the relay, S3, DynamoDB and CloudWatch, each a small HTTP/1.1 server over TLS 1.3 on loopback,
//! with certificates made at run time. What it answers, each test says itself, and it can be late, cut or wrong.

#[cfg(test)]
pub(crate) mod server {
    use crate::bridge::tls::der;
    use crate::wire::time::{rfc3339_utc, unix_now};
    use ai_env_worker::certs::{relay_ca, relay_leaf, Issued};
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
    use rustls::crypto::CryptoProvider;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use serde_json::Value;
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::sync::mpsc::UnboundedReceiver;

    /// A request as it came.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Asked {
        /// `POST /v1/present`.
        pub(crate) line: String,
        pub(crate) headers: BTreeMap<String, String>,
        pub(crate) body: Vec<u8>,
        /// Whether all of the announced body came.
        pub(crate) whole: bool,
    }

    impl Asked {
        pub(crate) fn json(&self) -> Value {
            serde_json::from_slice(&self.body).unwrap()
        }

        pub(crate) fn header(&self, name: &str) -> Option<&str> {
            self.headers.get(name).map(String::as_str)
        }
    }

    pub(crate) enum Answer {
        Whole(u16, Vec<(&'static str, String)>, Vec<u8>),
        /// These bytes, then the end of the connection.
        Raw(Vec<u8>),
        /// Nothing, on a connection that stays.
        Silent,
        /// This one, but only after a while.
        Late(std::time::Duration, Box<Answer>),
        /// A listener's head, then each text as it comes; the connection ends with the channel.
        Lines(UnboundedReceiver<String>),
    }

    /// `Date` for `now`.
    pub(crate) fn date(now: u64) -> String {
        const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        let text = rfc3339_utc(now);
        format!("Mon, {} {} {} {} GMT", &text[8..10], MONTHS[text[5..7].parse::<usize>().unwrap() - 1], &text[..4], &text[11..19])
    }

    /// What every answer of the relay has.
    pub(crate) fn relays() -> Vec<(&'static str, String)> {
        vec![("ai-env-msg", "1".to_string()), ("date", date(unix_now()))]
    }

    /// An answer of the relay.
    pub(crate) fn json(status: u16, body: &Value) -> Answer {
        Answer::Whole(status, relays(), body.to_string().into_bytes())
    }

    /// A refusal of the relay.
    pub(crate) fn refusal(code: ai_env_messenger::wire::Code, text: &str) -> Answer {
        json(code.status(), &serde_json::json!({"error": {"code": code, "text": text}}))
    }

    /// SigV4 by its description, not by the crate that signed: the headers that came are the ones that were signed.
    pub(crate) fn assert_signed(asked: &Asked, service: &str, host: &str, id: &str, secret: &str) {
        use aws_lc_rs::{digest, hmac};
        let sha = |bytes: &[u8]| hex::encode(digest::digest(&digest::SHA256, bytes));
        let mac = |key: &[u8], text: &str| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes()).as_ref().to_vec();
        let date = asked.header("x-amz-date").unwrap();
        let scope = format!("{}/eu-central-1/{service}/aws4_request", &date[..8]);
        let given = asked.header("authorization").unwrap();
        let names = given.split("SignedHeaders=").nth(1).unwrap().split(',').next().unwrap();
        for name in ["host", "x-amz-date", if service == "s3" { "x-amz-expected-bucket-owner" } else { "x-amz-target" }] {
            assert!(names.split(';').any(|n| n == name), "{name} is not signed: {names}");
        }
        let headers: String = names.split(';').map(|n| format!("{n}:{}\n", asked.header(n).unwrap())).collect();
        let (method, target) = asked.line.split_once(' ').unwrap();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let request = format!("{method}\n{path}\n{query}\n{headers}\n{names}\n{}", sha(&asked.body));
        let mut key = format!("AWS4{secret}").into_bytes();
        for part in scope.split('/') {
            key = mac(&key, part);
        }
        let signature = hex::encode(mac(&key, &format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", sha(request.as_bytes()))));
        assert_eq!(given, format!("AWS4-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders={names}, Signature={signature}"));
        assert_eq!(asked.header("host"), Some(host));
    }

    /// A server's certificate and key, and the authority that a client must trust for them.
    pub(crate) struct Shown {
        pub(crate) authority: Vec<u8>,
        leaf: Issued,
    }

    /// The relay's, as `ai-env relay tls init` makes them.
    pub(crate) fn relays_own() -> Shown {
        relays_own_made_at(unix_now())
    }

    /// The same, made at `now`: good from an hour before to 397 days after that.
    pub(crate) fn relays_own_made_at(now: u64) -> Shown {
        let ca = relay_ca(now).unwrap();
        let leaf = relay_leaf(&ca, Ipv4Addr::LOCALHOST, now).unwrap();
        Shown { authority: ca.cert_der.clone(), leaf }
    }

    /// For the name `host`, a P-256 certificate that is its own authority.
    pub(crate) fn of_host(host: &str) -> Shown {
        let seq = |parts: &[Vec<u8>]| der(0x30, &parts.concat());
        let (oid, bits) = (|id: &[u8]| der(0x06, id), |b: &[u8]| der(0x03, &[&[0], b].concat()));
        let ecdsa_sha256 = seq(&[oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
        let p256 = seq(&[oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])]);
        // An hour ago to an hour from now, each as YYMMDDHHMMSSZ.
        let time = |unix: u64| der(0x17, format!("{}Z", rfc3339_utc(unix)[2..19].replace(['-', 'T', ':'], "")).as_bytes());
        let name = seq(&[der(0x31, &seq(&[oid(&[0x55, 0x04, 0x03]), der(0x0c, b"a stand-in")]))]);
        let names = der(0xa3, &seq(&[seq(&[oid(&[0x55, 0x1d, 0x11]), der(0x04, &seq(&[der(0x82, host.as_bytes())]))])]));

        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let key = seq(&[p256, bits(pair.public_key().as_ref())]);
        let tbs = seq(&[der(0xa0, &der(0x02, &[2])), der(0x02, &[1]), ecdsa_sha256.clone(), name.clone(), seq(&[time(unix_now() - 3_600), time(unix_now() + 3_600)]), name, key, names]);
        let signature = pair.sign(&aws_lc_rs::rand::SystemRandom::new(), &tbs).unwrap();
        let cert_der = seq(&[tbs, ecdsa_sha256, bits(signature.as_ref())]);
        Shown { authority: cert_der.clone(), leaf: Issued { cert_der, key_pkcs8: pair.to_pkcs8v1().unwrap().as_ref().to_vec().into() } }
    }

    pub(crate) struct Server {
        pub(crate) address: SocketAddr,
        pub(crate) authority: Vec<u8>,
        asked: Arc<Mutex<Vec<Asked>>>,
        /// Connections, and those that have ended.
        connected: Arc<AtomicUsize>,
        ended: Arc<AtomicUsize>,
        task: tokio::task::AbortHandle,
    }

    impl Server {
        /// Serves `answer` of each request and its place among all of them, from 0. It takes what `provider` has, TLS 1.3 only.
        pub(crate) async fn start(shown: Shown, provider: CryptoProvider, answer: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> Server {
            let key = PrivateKeyDer::Pkcs8(shown.leaf.key_pkcs8.to_vec().into());
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(shown.leaf.cert_der)], key)
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (asked, connected, ended, answer) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(answer));
            let task = tokio::spawn({
                let (asked, connected, ended) = (asked.clone(), connected.clone(), ended.clone());
                async move {
                    while let Ok((tcp, _)) = listener.accept().await {
                        connected.fetch_add(1, Ordering::SeqCst);
                        let (acceptor, asked, ended, answer) = (acceptor.clone(), asked.clone(), ended.clone(), answer.clone());
                        tokio::spawn(async move {
                            if let Ok(mut tls) = acceptor.accept(tcp).await {
                                while serve(&mut tls, &asked, answer.as_ref()).await.is_some() {}
                                let _ = tls.shutdown().await;
                            }
                            ended.fetch_add(1, Ordering::SeqCst);
                        });
                    }
                }
            });
            Server { address, authority: shown.authority, asked, connected, ended, task: task.abort_handle() }
        }

        pub(crate) fn asked(&self) -> Vec<Asked> {
            self.asked.lock().unwrap().clone()
        }

        pub(crate) fn lines(&self) -> Vec<String> {
            self.asked().into_iter().map(|a| a.line).collect()
        }

        pub(crate) fn connected(&self) -> usize {
            self.connected.load(Ordering::SeqCst)
        }

        pub(crate) fn ended(&self) -> usize {
            self.ended.load(Ordering::SeqCst)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    type Tls = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

    /// One request and its answer; `None` when the connection is over.
    async fn serve(tls: &mut Tls, asked: &Mutex<Vec<Asked>>, answer: &(dyn Fn(usize, &Asked) -> Answer + Send + Sync)) -> Option<()> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tls.read_u8().await.ok()?);
        }
        let head = String::from_utf8(head).unwrap();
        let mut lines = head.split("\r\n");
        let line = lines.next().unwrap().strip_suffix(" HTTP/1.1").expect("HTTP/1.1").to_string();
        let headers: BTreeMap<String, String> = lines.filter_map(|l| l.split_once(": ")).map(|(k, v)| (k.to_ascii_lowercase(), v.to_string())).collect();
        assert!(!headers.contains_key("transfer-encoding"), "a body without a length: {headers:?}");
        let length = headers.get("content-length").map_or(0, |v| v.parse::<usize>().unwrap());
        let mut body = Vec::with_capacity(length);
        let whole = loop {
            if body.len() == length {
                break true;
            }
            if !matches!((&mut *tls).take((length - body.len()) as u64).read_buf(&mut body).await, Ok(1..)) {
                break false;
            }
        };
        let request = Asked { line, headers, body, whole };
        let at = {
            let mut asked = asked.lock().unwrap();
            asked.push(request.clone());
            asked.len() - 1
        };
        if !whole {
            return None;
        }
        let mut answer = answer(at, &request);
        while let Answer::Late(wait, then) = answer {
            tokio::time::sleep(wait).await;
            answer = *then;
        }
        match answer {
            Answer::Late(..) => unreachable!("it has come"),
            Answer::Whole(status, headers, body) => {
                let headers: String = headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
                tls.write_all(format!("HTTP/1.1 {status} X\r\n{headers}content-length: {}\r\n\r\n", body.len()).as_bytes()).await.ok()?;
                tls.write_all(&body).await.ok()?;
                tls.flush().await.ok()
            }
            Answer::Raw(bytes) => {
                tls.write_all(&bytes).await.ok()?;
                tls.flush().await.ok()?;
                None
            }
            // Until the other side goes.
            Answer::Silent => {
                let _ = tls.read_u8().await;
                None
            }
            Answer::Lines(mut lines) => {
                let headers: String = relays().iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
                tls.write_all(format!("HTTP/1.1 200 X\r\n{headers}transfer-encoding: chunked\r\n\r\n").as_bytes()).await.ok()?;
                tls.flush().await.ok()?;
                loop {
                    let mut other = [0u8; 1];
                    tokio::select! {
                        text = lines.recv() => {
                            let text = text?;
                            tls.write_all(format!("{:x}\r\n{text}\r\n", text.len()).as_bytes()).await.ok()?;
                            tls.flush().await.ok()?;
                        }
                        gone = tls.read(&mut other) => {
                            if !matches!(gone, Ok(1..)) {
                                return None;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// DynamoDB, CloudWatch and S3 with the messenger's three copies in them, for the commands that only read. The record and the
/// log's lines are made by the relay's own functions, the table's entries as `ai-env-relay`'s store writes them.
#[cfg(test)]
pub(crate) mod cloud {
    use super::super::aws::{Aws, Bucket, Logs, Table};
    use super::server::{of_host, Answer, Asked, Server};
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
        Answer::Whole(200, vec![("date", super::server::date(unix_now()))], body.to_string().into_bytes())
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
}
