//! For the messenger's tests: the relay and AWS, each a small HTTP/1.1 server over TLS 1.3 on loopback, with certificates
//! made at run time. What it answers, each test says itself, and it can be late, cut or wrong.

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
        /// These bytes and nothing more, on a connection that stays.
        Stops(Vec<u8>),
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

    /// The relay's answer to `asked`, if that is about an upload: it has a place for each, and takes the bytes.
    pub(crate) fn takes_files(asked: &Asked) -> Option<Answer> {
        if asked.line == "POST /v1/files" {
            return Some(json(200, &serde_json::json!({"uploads": [{"upload": uuid::Uuid::now_v7().to_string(), "expires_at": unix_now() + 3_600}]})));
        }
        Some(json(200, &serde_json::json!({"upload": asked.line.strip_prefix("PUT /v1/files/")?})))
    }

    fn file_head(info: &Value) -> Vec<(&'static str, String)> {
        let info: ai_env_messenger::wire::FileInfo = serde_json::from_value(info.clone()).unwrap();
        [relays(), vec![("ai-env-msg-file", info.to_header())]].concat()
    }

    /// The relay gives `bytes` as the file `info`.
    pub(crate) fn file(info: &Value, bytes: &[u8]) -> Answer {
        Answer::Whole(200, file_head(info), bytes.to_vec())
    }

    /// The same file, which ends with its connection after `bytes`.
    pub(crate) fn cut(info: &Value, bytes: &[u8]) -> Answer {
        Answer::Raw(beginning(info, bytes))
    }

    /// The same file, which stands still after `bytes`.
    pub(crate) fn stuck(info: &Value, bytes: &[u8]) -> Answer {
        Answer::Stops(beginning(info, bytes))
    }

    fn beginning(info: &Value, bytes: &[u8]) -> Vec<u8> {
        let head: String = file_head(info).iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
        [format!("HTTP/1.1 200 X\r\n{head}content-length: {}\r\n\r\n", info["size"]).as_bytes(), bytes].concat()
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

    /// A token of the right form for `name`; its signature, 3,309 bytes as ML-DSA-65 makes them, is nobody's.
    pub(crate) fn token(name: &str, to: &[&str], exp: u64) -> String {
        use ai_env_messenger::limits::{PER_HOUR_DEFAULT, TOKEN_TTL_S};
        use ai_env_messenger::token::{assemble, audience, signing_input, Claims};
        let claims = Claims {
            iss: "mac-1".into(),
            sub: name.into(),
            aud: audience("ai-env-relay"),
            iat: exp - TOKEN_TTL_S,
            exp,
            ttl: TOKEN_TTL_S,
            jti: uuid::Uuid::now_v7().to_string(),
            per_hour: PER_HOUR_DEFAULT,
            to: to.iter().map(ToString::to_string).collect(),
        };
        assemble(&signing_input(&crate::temp_values::random_alnum(43), &claims).unwrap(), &[0; 3_309])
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
            Answer::Stops(bytes) => {
                tls.write_all(&bytes).await.ok()?;
                tls.flush().await.ok()?;
                let _ = tls.read_u8().await;
                None
            }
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

/// A relay that keeps its messages, as the real one does: who gets which, how far each one is, and who listens.
#[cfg(test)]
pub(crate) mod keeping {
    use super::server::{json, refusal, Answer, Asked};
    use crate::wire::time::unix_now;
    use ai_env_messenger::wire::{Code, State};
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, MutexGuard};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

    #[derive(Clone, Default)]
    pub(crate) struct Keeps(Arc<Mutex<Kept>>);

    #[derive(Default)]
    struct Kept {
        /// Each agent's messages: number 1 is the first of them.
        boxes: BTreeMap<String, Vec<Message>>,
        listeners: BTreeMap<String, UnboundedSender<String>>,
        /// How often somebody began to listen for a name.
        listened: BTreeMap<String, usize>,
        /// What was sent through the relay, by its id.
        sent: Vec<Value>,
        /// The ids of new starts.
        fresh: Vec<Value>,
        away: bool,
    }

    struct Message {
        from: String,
        text: String,
        state: State,
        /// Each state that it had, in words.
        was: Vec<String>,
    }

    fn word(state: State) -> String {
        json!(state).as_str().unwrap().to_string()
    }

    impl Message {
        fn becomes(&mut self, state: State) {
            if self.state != state {
                self.state = state;
                self.was.push(word(state));
            }
        }

        fn as_json(&self, number: usize) -> Value {
            let again = matches!(self.state, State::Handed | State::WaitingOwner);
            json!({"number": number, "from": self.from, "kind": "text", "text": self.text, "files": [], "stored_at": unix_now(), "state": self.state, "again": again})
        }

        fn event(&self, number: usize) -> String {
            let mut event = self.as_json(number);
            event["ev"] = json!("message");
            format!("{event}\n")
        }
    }

    impl Kept {
        fn put(&mut self, to: &str, from: &str, text: &str) -> usize {
            let all = self.boxes.entry(to.to_string()).or_default();
            all.push(Message { from: from.to_string(), text: text.to_string(), state: State::Stored, was: Vec::new() });
            if let Some(listener) = self.listeners.get(to) {
                let _ = listener.send(all[all.len() - 1].event(all.len()));
            }
            all.len()
        }

        fn listen(&mut self, name: &str, to: &[String], exp: u64) -> Answer {
            let (tell, lines) = unbounded_channel();
            tell.send(format!("{}\n", json!({"ev": "hello", "name": name, "to": to, "now": unix_now(), "exp": exp}))).unwrap();
            let all = || self.boxes.get(name).into_iter().flatten().enumerate().map(|(i, m)| (i + 1, m));
            // First what was handed over, then what waits.
            for (number, message) in all().filter(|(_, m)| matches!(m.state, State::Handed | State::WaitingOwner)).chain(all().filter(|(_, m)| m.state == State::Stored)) {
                tell.send(message.event(number)).unwrap();
            }
            *self.listened.entry(name.to_string()).or_default() += 1;
            if let Some(other) = self.listeners.insert(name.to_string(), tell) {
                let _ = other.send(format!("{}\n", json!({"ev": "bye", "code": "elsewhere"})));
            }
            Answer::Lines(lines)
        }
    }

    impl Keeps {
        fn kept(&self) -> MutexGuard<'_, Kept> {
            self.0.lock().unwrap()
        }

        /// The answer to any request but one for files.
        pub(crate) fn answer(&self, asked: &Asked) -> Answer {
            let mut kept = self.kept();
            if kept.away {
                return Answer::Raw(Vec::new());
            }
            let token = asked.header("authorization").and_then(|a| a.strip_prefix("Bearer ")).map(ai_env_messenger::token::peek);
            let Some(Ok(claims)) = token else { return refusal(Code::TokenRefused, "no token") };
            let name = claims.sub.as_str();
            let (method, path) = asked.line.split_once(' ').unwrap();
            let bad = || refusal(Code::BadRequest, "no test asks this");
            let part: Vec<&str> = path.trim_start_matches("/v1/").split('/').collect();
            match (method, &part[..]) {
                ("POST", ["present"]) => {
                    let fresh = asked.json()["fresh"].clone();
                    if fresh.is_string() && !kept.fresh.contains(&fresh) {
                        kept.fresh.push(fresh);
                        kept.boxes.entry(name.to_string()).or_default().iter_mut().filter(|m| !m.state.is_final()).for_each(|m| m.becomes(State::Expired));
                    }
                    json(200, &json!({"name": name, "now": unix_now(), "exp": claims.exp, "waiting": 0}))
                }
                ("GET", ["listen"]) => kept.listen(name, &claims.to, claims.exp),
                ("GET", ["messages?state=waiting"]) => json(200, &json!({"messages": [], "more": false})),
                ("POST", ["messages"]) => {
                    let message = asked.json();
                    let number = kept.sent.iter().position(|m| m["id"] == message["id"]).unwrap_or(kept.sent.len());
                    if number == kept.sent.len() {
                        for to in message["to"].as_array().unwrap() {
                            kept.put(to.as_str().unwrap(), name, message["text"].as_str().unwrap());
                        }
                        kept.sent.push(message);
                    }
                    json(200, &json!({"number": number + 1, "stored_at": 1, "expires_at": 2}))
                }
                (_, ["messages", number, rest @ ..]) => {
                    let Ok(number) = number.parse::<usize>() else { return bad() };
                    let Some(message) = kept.boxes.get_mut(name).and_then(|all| all.get_mut(number.wrapping_sub(1))) else { return refusal(Code::NoSuchMessage, "there is no such message") };
                    match (method, rest) {
                        ("GET", []) => json(200, &message.as_json(number)),
                        ("POST", ["state"]) => {
                            let next: State = serde_json::from_value(asked.json()["state"].clone()).unwrap();
                            if !message.state.may_become(next) {
                                return refusal(Code::BadState, "it is at its end");
                            }
                            message.becomes(next);
                            json(200, &json!({"state": next}))
                        }
                        _ => bad(),
                    }
                }
                _ => bad(),
            }
        }

        /// A message `from` another agent; its number for `to`.
        pub(crate) fn send(&self, from: &str, to: &str, text: &str) -> usize {
            self.kept().put(to, from, text)
        }

        /// From now on nobody gets an answer, and every listener's connection is cut; or it is there again.
        #[allow(dead_code)] // for the end-to-end tests alone
        pub(crate) fn away(&self, away: bool) {
            let mut kept = self.kept();
            kept.away = away;
            kept.listeners.clear();
        }

        /// What became of message `number` of `name`: each state after the first one.
        pub(crate) fn was(&self, name: &str, number: usize) -> Vec<String> {
            self.kept().boxes[name][number - 1].was.clone()
        }

        /// How often somebody began to listen for `name`.
        pub(crate) fn listened(&self, name: &str) -> usize {
            self.kept().listened.get(name).copied().unwrap_or(0)
        }

        /// What agents sent through the relay, each message once.
        pub(crate) fn sent(&self) -> Vec<Value> {
            self.kept().sent.clone()
        }
    }
}
