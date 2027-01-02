//! The messenger's client: what an agent's program asks the relay (`ai_env_messenger::wire`), with the agent's token.
//!
//! - The connection: `tls::messenger_client`. It goes to the address in `relay.json`, and nothing is sent before the relay
//!   has shown a certificate of its own authority for the name `ai-env-relay`.
//! - The token is asked for before every request ([`TokenSource`]), so a renewed one needs no restart.
//! - Each step has a time limit and each answer a largest size. What a newer relay adds (events, codes, kinds, states,
//!   fields) breaks nothing.
//! - Files go through the relay too, in pieces and one at a time for each name. While it has no place for one, it says so
//!   before any byte moves, and this side waits. Their size and SHA-256 are checked here as well.
//! - On a Mac the relay is behind `ai-env relay way`: its program runs before anything is asked, and what it knows of a
//!   connection that fails is said in the place of "connection refused".
//! - A [`Failure`] holds no link and no token.
use crate::bridge::registry::read_regular_file;
use crate::bridge::relay::way;
use crate::bridge::tls;
use crate::wire::redact::{scrub, Secret};
use crate::wire::time::parse_rfc3339_utc;
use ai_env_messenger::limits::{transfer_s, BODY_MAX, CALL_S, FILE_BYTES_MAX, FILE_HEADER, PIECE, SEND_S, TICK_DEAD_S, TRANSFER_WAIT_S, VERSION, VERSION_HEADER};
use ai_env_messenger::secrets::{self, Scan};
use ai_env_messenger::token::{looks_like, peek, Claims, TOKEN_MAX};
use ai_env_messenger::wire::{
    valid_file_name, valid_sha256, Code, Delivery, ErrorBody, Event, FileInfo, FileToUpload, Head, NewMessage, Present, Presented, Report, Reported, SourceCall, State, Status, Stored, UploadRequest, Uploaded,
    Uploads, Waiting,
};
use ai_env_worker::certs::RELAY_DNS;
use ai_env_worker::globs::valid_uuid;
use bytes::Bytes;
use reqwest::header::{HeaderName, HeaderValue, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, DATE};
use reqwest::{Method, RequestBuilder, Response, StatusCode};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::CertificateDer;
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout, Instant};

/// The longest answer, and the longest line of a listener: a message whose text needed the longest body, and its files.
const ANSWER_MAX: usize = BODY_MAX + 65_536;
/// How often a request is made, when its answer is lost or says that a little later it can go through.
const TRIES: u32 = 4;
/// Pages of [`Client::waiting`]: more messages than [`ai_env_messenger::limits::WAITING_MAX`] allows of every sender.
const PAGES_MAX: usize = 200;
/// The end of a piece that is looked at again with the next one, for a token across the two.
const OVERLAP: usize = 1_024;

/// `relay.json`: where the relay is and how it is known. `ai-env messenger tokens` writes it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Relay {
    pub address: IpAddr,
    pub port: u16,
    /// Its name in a token's `aud`.
    pub relay_id: String,
    /// The certificate of its authority, PEM.
    pub authority: String,
}

/// Why something did not work. It says so to a person, and never holds a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The relay's reason; none when it gave no answer, or when the reason is on this side.
    pub code: Option<Code>,
    pub text: String,
    /// The receiver that it is about.
    pub name: Option<String>,
    /// Unix seconds: when to try again.
    pub until: Option<u64>,
    /// The relay may have done it all the same: an answer to this call was lost, whatever the last one says. Only the same
    /// request, made again, tells.
    pub unsure: bool,
}

impl Failure {
    /// One of this side.
    pub fn here(text: impl Into<String>) -> Failure {
        Failure { code: None, text: text.into(), name: None, until: None, unsure: false }
    }

    /// One that the relay would answer with `code`.
    pub fn of(code: Code, text: impl Into<String>) -> Failure {
        Failure { code: Some(code), ..Failure::here(text) }
    }

    /// Whether only another token helps.
    pub fn is_token(&self) -> bool {
        matches!(self.code, Some(Code::TokenRefused | Code::TokenEnded | Code::TokenReplaced | Code::TokenRevoked))
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Failure {}

/// Where the token is.
pub trait TokenSource: Send + Sync {
    /// The token now. It is asked for before every request.
    fn token(&self) -> Result<Secret<String>, Failure>;
}

/// `tokens/NAME.jwt`.
pub struct TokenFile(pub PathBuf);

impl TokenSource for TokenFile {
    fn token(&self) -> Result<Secret<String>, Failure> {
        let file = self.0.display();
        let text = read_regular_file(&self.0).map_err(|e| Failure::here(e.to_string()))?;
        let text = text.ok_or_else(|| Failure::here(format!("there is no token here ({file}): the owner makes one with ai-env messenger tokens")))?;
        let token = text.trim();
        if token.is_empty() || token.len() > TOKEN_MAX || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Failure::here(format!("{file} holds no token: the owner makes a new one with ai-env messenger tokens")));
        }
        Ok(Secret::new(token.to_string()))
    }
}

/// The time limits.
#[derive(Debug, Clone, Copy)]
struct Times {
    /// A connection, its TLS included. The tunnel of a Mac may hold it for up to 18 s, until its SSH stands.
    connect: Duration,
    /// A request, from its connection to the last byte of its answer. The relay takes a body for 20 s and then does its work.
    answer: Duration,
    /// The same for a message with files, which the relay reads and copies first ([`SEND_S`]). Who gives up before the relay does has the same work begin anew each time.
    files: Duration,
    /// A listener's connection without a byte.
    silence: Duration,
    /// A file that does not move.
    stall: Duration,
    /// After the last byte of an upload of so many: the relay still gives what it holds to its store, and says nothing until that
    /// has all of it. It ends this itself when its time for the whole transfer is over.
    store: fn(u64) -> Duration,
    /// How long this side waits, in all, while the relay has no place for a file.
    wait: Duration,
    /// The pause before it asks for one again.
    busy: Duration,
    /// The first pause; each next one is twice as long.
    pause: Duration,
    /// The longest one.
    pause_max: Duration,
    /// How long a request that got no connection is made again: the relay starts anew, or all agents that lost it at the same
    /// moment come back at once and wait for each other.
    knock: Duration,
    /// How often a listener without a good token looks for a new one.
    look: Duration,
}

impl Default for Times {
    fn default() -> Times {
        let s = Duration::from_secs;
        Times { connect: s(20), answer: s(60), files: s(SEND_S + 60), silence: s(TICK_DEAD_S), stall: s(60), store: |size| Duration::from_secs(transfer_s(size)), wait: s(TRANSFER_WAIT_S), busy: s(5), pause: s(1), pause_max: s(30), knock: s(45), look: s(5) }
    }
}

impl Times {
    /// For tests: short pauses, and time for a busy Mac everywhere else.
    #[cfg(test)]
    fn quick() -> Times {
        let ms = Duration::from_millis;
        Times { connect: ms(20_000), answer: ms(20_000), files: ms(20_000), silence: ms(20_000), stall: ms(20_000), store: |_| Duration::from_secs(20), wait: ms(60_000), busy: ms(10), pause: ms(5), pause_max: ms(20), knock: ms(100), look: ms(10) }
    }

    /// The pause before the try after `n` that failed. A part of it is chance: many programs that lost the relay at once do
    /// not come back at once.
    fn pause(&self, n: u32) -> Duration {
        about(self.pause.saturating_mul(1 << n.saturating_sub(1).min(16)).min(self.pause_max))
    }
}

/// `whole`, a quarter shorter or longer by chance.
fn about(whole: Duration) -> Duration {
    let mut b = [0u8; 4];
    // Without a random number there is no chance in it.
    let part = getrandom::fill(&mut b).map_or(0.5, |()| f64::from(u32::from_be_bytes(b)) / f64::from(u32::MAX));
    whole.mul_f64(0.75 + part / 2.0)
}

/// What a client asks of the tunnel's program, when its way to the relay goes through it.
#[derive(Clone, Copy)]
struct Tunnel {
    /// It runs, started now if need be, or why it cannot. It blocks.
    ready: fn() -> Result<(), way::NoWay>,
    /// Why connections through it fail now.
    reason: fn() -> Option<String>,
}

impl Tunnel {
    /// The one for `relay`: none when that has an address of its own.
    fn to(relay: &Relay) -> Option<Tunnel> {
        (relay.address == IpAddr::V4(Ipv4Addr::LOCALHOST) && relay.port == way::PORT).then_some(Tunnel { ready: way::ready, reason: way::reason })
    }
}

/// An answer of the relay, whole.
struct Reply {
    status: StatusCode,
    version: bool,
    date: Option<u64>,
    body: Vec<u8>,
}

/// A try that failed.
struct Miss {
    failure: Failure,
    /// The same request may go through a little later.
    again: bool,
    /// The relay took no connection.
    no_connection: bool,
    /// The relay's certificate is not good at the time that this Mac's clock shows.
    out_of_date: bool,
}

impl Miss {
    /// No answer. Nothing leaves before the connection stands: only after that the request may have come in. `reason` is why
    /// the tunnel gives no connection, when it knows.
    fn lost(e: reqwest::Error, reason: Option<String>) -> Miss {
        let (no_connection, out_of_date) = (e.is_connect(), out_of_date(&e));
        // It answers `off` for a moment only, then its port is shut until it is switched on.
        let shut = causes(&e).filter_map(|e| e.downcast_ref::<std::io::Error>()).any(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);
        let shut = if shut { ". It starts anew, or the messenger is off: try again later. Only the owner can switch it on: ai-env messenger on" } else { "" };
        let why = reason.unwrap_or_else(|| format!("{}{shut}", why(e)));
        Miss { failure: Failure { unsure: !no_connection, ..Failure::here(format!("no answer from the relay: {why}")) }, again: true, no_connection, out_of_date }
    }

    /// The same request may go through a little later.
    fn passing(failure: Failure) -> Miss {
        Miss { again: true, ..Miss::end(failure) }
    }

    /// An answer that does not say what became of the request.
    fn unclear(failure: Failure) -> Miss {
        Miss::end(Failure { unsure: true, ..failure })
    }

    fn end(failure: Failure) -> Miss {
        Miss { failure, again: false, no_connection: false, out_of_date: false }
    }
}

impl Reply {
    /// The whole answer of `reply`, at most [`ANSWER_MAX`] bytes.
    async fn read(reply: Response) -> Result<Reply, Miss> {
        let header = |name: &HeaderName| reply.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
        let status = reply.status();
        let version = speaks(&reply);
        let date = header(&DATE).as_deref().and_then(http_date);
        let body = limited(reply, ANSWER_MAX).await.map_err(|e| Miss::lost(e, None))?;
        let body = body.ok_or_else(|| Miss::unclear(Failure::here(format!("the relay's answer is longer than {ANSWER_MAX} bytes"))))?;
        Ok(Reply { status, version, date, body })
    }

    /// Why the relay refused, if it did.
    fn refusal(&self) -> Option<Miss> {
        if self.status.is_success() {
            return (!self.version).then(|| Miss::unclear(other_version()));
        }
        let Ok(ErrorBody { error }) = serde_json::from_slice(&self.body) else {
            let text = format!("the relay answered HTTP {} without a reason", self.status.as_u16());
            return Some(Miss::unclear(if self.version { Failure::here(text) } else { other_version() }));
        };
        // The one refusal that the relay also gives when it does not know whether its stores took it.
        let unsure = error.code == Code::StoreFault;
        let failure = Failure { code: Some(error.code), text: clean(&error.text), name: error.name.map(|n| clean(&n)), until: error.until, unsure };
        Some(Miss { again: error.code.passes(), ..Miss::end(failure) })
    }

    /// This answer, unless the relay refused.
    fn good(self) -> Result<Reply, Miss> {
        self.refusal().map_or(Ok(self), Err)
    }

    fn json<T: DeserializeOwned>(&self) -> Result<T, Failure> {
        serde_json::from_slice(&self.body).map_err(|_| Failure { unsure: true, ..not_understood() })
    }
}

/// Whether `reply` is of this version of the messenger.
fn speaks(reply: &Response) -> bool {
    reply.headers().get(VERSION_HEADER).is_some_and(|v| v.as_bytes() == VERSION.to_string().as_bytes())
}

fn other_version() -> Failure {
    Failure::here("the relay speaks another version of the messenger: update ai-env on this machine, or the relay")
}

fn not_understood() -> Failure {
    Failure::here("the relay's answer is not one to this request")
}

/// A text of the relay for a person: one line, not long, and without anything that has the look of a secret or a link.
fn clean(text: &str) -> String {
    let line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(500).collect();
    if line.contains("://") {
        return "the relay gave a reason that holds a link: it is not shown".to_string();
    }
    scrub(&line).into_owned()
}

/// The deepest reason of `e`, without its URL.
pub(super) fn why(e: reqwest::Error) -> String {
    if e.is_timeout() {
        return if e.is_connect() { "it takes no connection in time" } else { "it is too late" }.to_string();
    }
    let e = e.without_url();
    let mut last: &dyn std::error::Error = &e;
    while let Some(source) = last.source() {
        last = source;
    }
    // rustls adds a link to its manual.
    let text = last.to_string();
    clean(text.split(": https://").next().unwrap_or_default())
}

/// `e` and every reason behind it.
fn causes(e: &reqwest::Error) -> impl Iterator<Item = &(dyn std::error::Error + 'static)> {
    std::iter::successors(Some(e as &(dyn std::error::Error + 'static)), |e| {
        // An `io::Error` does not name what it holds as its source.
        match e.downcast_ref::<std::io::Error>().and_then(std::io::Error::get_ref) {
            Some(held) => Some(held),
            None => e.source(),
        }
    })
}

/// Whether a certificate was refused for its dates: the one thing in it that this Mac's clock decides.
fn out_of_date(e: &reqwest::Error) -> bool {
    use rustls::CertificateError::{Expired, ExpiredContext, NotValidYet, NotValidYetContext};
    causes(e).any(|e| matches!(e.downcast_ref(), Some(rustls::Error::InvalidCertificate(Expired | ExpiredContext { .. } | NotValidYet | NotValidYetContext { .. }))))
}

/// The body of `reply`, or `None` when it is longer than `max`.
pub(super) async fn limited(mut reply: Response, max: usize) -> Result<Option<Vec<u8>>, reqwest::Error> {
    let mut body = Vec::new();
    while let Some(piece) = reply.chunk().await? {
        if body.len() + piece.len() > max {
            return Ok(None);
        }
        body.extend_from_slice(&piece);
    }
    Ok(Some(body))
}

/// An HTTP `Date` (`Sun, 06 Nov 1994 08:49:37 GMT`) in unix seconds.
pub(super) fn http_date(text: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let parts: Vec<&str> = text.split(' ').collect();
    let [_, day, month, year, time, "GMT"] = parts[..] else { return None };
    let month = MONTHS.iter().position(|m| *m == month)? + 1;
    parse_rfc3339_utc(&format!("{year}-{month:02}-{day}T{time}Z"))
}

/// Why [`Client::clock`] has no time to tell.
#[derive(Debug)]
pub enum NoClock {
    /// The relay did not answer.
    Silent(Failure),
    /// It was reached, but its certificate is not good at the time that this Mac's clock shows: one of the two is wrong.
    Certificate(Failure),
}

/// A file's bytes, from their beginning.
pub type Source = Box<dyn AsyncRead + Send + Unpin>;

/// One agent's side of the messenger. A copy shares its connections.
#[derive(Clone)]
pub struct Client {
    base: String,
    http: reqwest::Client,
    tunnel: Option<Tunnel>,
    token: Arc<dyn TokenSource>,
    times: Times,
}

impl Client {
    pub fn new(relay: Relay, token: Arc<dyn TokenSource>) -> Result<Client, Failure> {
        Client::with(&relay, token, Times::default())
    }

    fn with(relay: &Relay, token: Arc<dyn TokenSource>, times: Times) -> Result<Client, Failure> {
        let authority = CertificateDer::from_pem_slice(relay.authority.as_bytes()).map_err(|_| Failure::here("relay.json holds no certificate of the relay's authority: ai-env messenger tokens writes it anew"))?;
        let http = tls::messenger_client(authority, SocketAddr::new(relay.address, relay.port), times.connect).map_err(Failure::here)?;
        Ok(Client { base: format!("https://{RELAY_DNS}:{}", relay.port), http, tunnel: Tunnel::to(relay), token, times })
    }

    /// For the tests of the commands: one that makes short pauses.
    #[cfg(test)]
    pub(super) fn quick(relay: &Relay, token: Arc<dyn TokenSource>) -> Client {
        Client::with(relay, token, Times::quick()).unwrap()
    }

    /// The same relay for the holder of another token, over the same connection.
    pub fn holder(&self, token: Arc<dyn TokenSource>) -> Client {
        Client { token, ..self.clone() }
    }

    /// What this agent's own token says, unverified: its name, whom it may write to, its end. No request.
    pub fn claims(&self) -> Result<Claims, Failure> {
        let token = self.token.token()?;
        peek(token.expose()).map_err(|_| Failure::here("the token's file holds something else than a messenger token: the owner makes a new one with ai-env messenger tokens"))
    }

    // ---- requests -------------------------------------------------------------------------------

    fn request(&self, method: Method, path: &str, token: Option<&Secret<String>>) -> Result<RequestBuilder, Failure> {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).header(VERSION_HEADER, VERSION);
        if let Some(token) = token {
            let mut bearer = HeaderValue::from_str(&format!("Bearer {}", token.expose())).map_err(|_| Failure::here("the token holds characters that no token has"))?;
            bearer.set_sensitive(true);
            request = request.header(AUTHORIZATION, bearer);
        }
        Ok(request)
    }

    /// Whether the way to the relay is there, or why not. Asked before each request, because its connection may be a new one.
    async fn way(&self) -> Result<(), way::NoWay> {
        let Some(tunnel) = self.tunnel else { return Ok(()) };
        let ready = timeout(self.times.connect, tokio::task::spawn_blocking(tunnel.ready)).await;
        ready.map_or_else(|_| Err("the tunnel to the relay does not start in time".to_string().into()), |asked| asked.unwrap_or_else(|_| Err("the tunnel to the relay could not be started".to_string().into())))
    }

    /// Why the tunnel gives no connection, when it knows.
    fn reason(&self, e: &reqwest::Error) -> Option<String> {
        self.tunnel.filter(|_| e.is_connect()).and_then(|tunnel| (tunnel.reason)())
    }

    /// Sends `request`: the head of its answer.
    async fn sent(&self, request: RequestBuilder) -> Result<Response, Miss> {
        self.way().await.map_err(|no| {
            let failure = Failure::here(format!("no way to the relay: {}", no.why));
            if no.lasting { Miss::end(failure) } else { Miss { no_connection: true, ..Miss::passing(failure) } }
        })?;
        request.send().await.map_err(|e| {
            let reason = self.reason(&e);
            Miss::lost(e, reason)
        })
    }

    /// One try, given up after `limit`. A `POST` always has a body and so a length, which the relay asks for.
    async fn once(&self, method: Method, path: &str, token: Option<&Secret<String>>, body: Option<Bytes>, limit: Duration) -> Result<Reply, Miss> {
        let mut request = self.request(method, path, token).map_err(Miss::end)?.timeout(limit);
        if let Some(body) = body {
            // The HTTP client leaves the length of an empty body out.
            request = request.header(CONTENT_TYPE, "application/json").header(CONTENT_LENGTH, body.len()).body(body);
        }
        Reply::read(self.sent(request).await?).await
    }

    /// The answer to a request, made again as [`Tries`] says. `busy`: until then it waits while the relay has no place.
    async fn ask<T: DeserializeOwned>(&self, method: Method, path: &str, body: Option<Vec<u8>>, limit: Duration, busy: Option<Instant>) -> Result<T, Failure> {
        let (body, mut tries) = (body.map(Bytes::from), self.tries(busy));
        loop {
            let token = tries.token()?;
            match self.once(method.clone(), path, Some(token), body.clone(), limit).await.and_then(Reply::good) {
                Ok(reply) => return reply.json(),
                Err(miss) => tries.after(miss).await?,
            }
        }
    }

    fn tries(&self, busy: Option<Instant>) -> Tries<'_> {
        Tries { client: self, busy, without: Instant::now(), tried: 0, failed: 0, unsure: false, token: None }
    }

    /// Whether there is another token now than the one that was `used`.
    fn changed(&self, used: Option<&Secret<String>>) -> bool {
        self.token.token().is_ok_and(|now| used.is_none_or(|used| now.expose() != used.expose()))
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, Failure> {
        self.ask(Method::GET, path, None, self.times.answer, None).await
    }

    async fn post<T: DeserializeOwned>(&self, path: &str, body: &impl serde::Serialize, limit: Duration) -> Result<T, Failure> {
        self.post_until(path, body, limit, None).await
    }

    async fn post_until<T: DeserializeOwned>(&self, path: &str, body: &impl serde::Serialize, limit: Duration, busy: Option<Instant>) -> Result<T, Failure> {
        let body = serde_json::to_vec(body).map_err(|e| Failure::here(format!("the request cannot be written: {e}")))?;
        if body.len() > BODY_MAX {
            return Err(Failure::of(Code::TooLarge, format!("the request is {} bytes long; the relay takes {BODY_MAX}", body.len())));
        }
        self.ask(Method::POST, path, Some(body), limit, busy).await
    }

    /// One call of a data source, for the owner's panel: an op that reads, and its answer. It is asked once, since the page
    /// asks again by itself. The token is an agent token, and only the name [`CALL_NAME`] may do this.
    ///
    /// [`CALL_NAME`]: ai_env_messenger::limits::CALL_NAME
    pub async fn call<T: DeserializeOwned>(&self, asked: &SourceCall) -> Result<T, Failure> {
        let body = serde_json::to_vec(asked).map_err(|e| Failure::here(format!("the request cannot be written: {e}")))?;
        let token = self.token.token()?;
        // The relay says itself that a source gave no answer in time, a little later.
        let limit = self.times.connect + Duration::from_secs(CALL_S + 5);
        self.once(Method::POST, "/v1/call", Some(&token), Some(body.into()), limit).await.and_then(Reply::good).map_err(|miss| miss.failure)?.json()
    }

    /// The relay's clock, unix seconds. Needs no token and shows none: any answer has it.
    pub async fn clock(&self) -> Result<u64, NoClock> {
        let mut tried = 0;
        loop {
            let miss = match self.once(Method::GET, "/v1/messages?state=waiting", None, None, self.times.answer).await {
                Ok(reply) => return reply.date.ok_or_else(|| NoClock::Silent(Failure::here("the relay's answer does not say its time"))),
                Err(miss) => miss,
            };
            if miss.out_of_date {
                return Err(NoClock::Certificate(miss.failure));
            }
            tried += 1;
            if tried == TRIES || !miss.again {
                return Err(NoClock::Silent(miss.failure));
            }
            sleep(self.times.pause(tried)).await;
        }
    }

    /// Shows the token: the older ones of its name end. With `fresh`, a uuid for this one start, what was sent to the name before
    /// is not given to this holder. The same uuid again drops nothing more, another one all that came since.
    pub async fn present(&self, fresh: Option<&str>) -> Result<Presented, Failure> {
        let request = Present { fresh: fresh.map(str::to_string) };
        request.check().map_err(|code| Failure::of(code, "a fresh start needs a uuid"))?;
        self.post("/v1/present", &request, self.times.answer).await
    }

    /// Sends a message. After an `unsure` failure it may be stored: the same [`NewMessage`], with the same `id`, gets the first
    /// answer again and is never sent twice; a new one would be. After any other failure this call stored nothing.
    pub async fn send(&self, message: &NewMessage) -> Result<Stored, Failure> {
        check(message)?;
        let limit = if message.files.is_empty() { self.times.answer } else { self.times.files };
        let sent = self.post("/v1/messages", message, limit).await;
        sent.map_err(|failure| if failure.unsure { Failure { text: format!("{failure} (it is not known whether the message was stored)"), ..failure } } else { failure })
    }

    /// All messages that are not at their end, the oldest first, without their texts.
    pub async fn waiting(&self) -> Result<Vec<Head>, Failure> {
        let mut all: Vec<Head> = Vec::new();
        for _ in 0..PAGES_MAX {
            let after = all.last().map_or(0, |head| head.number);
            let path = if after == 0 { "/v1/messages?state=waiting".to_string() } else { format!("/v1/messages?state=waiting&after={after}") };
            let page: Waiting = self.get_json(&path).await?;
            let rises = page.messages.iter().try_fold(after, |last, head| (head.number > last).then_some(head.number)).is_some();
            if !rises || (page.more && page.messages.is_empty()) {
                return Err(not_understood());
            }
            all.extend(page.messages);
            if !page.more {
                return Ok(all);
            }
        }
        Err(Failure::here(format!("the relay's list has no end after {} messages", all.len())))
    }

    /// The message with this agent's number `n`: one it received or one it sent.
    pub async fn get(&self, n: u64) -> Result<Delivery, Failure> {
        let message: Delivery = self.get_json(&format!("/v1/messages/{n}")).await?;
        if message.number == n { Ok(message) } else { Err(not_understood()) }
    }

    /// Where the sent message `n` stands at each of its receivers.
    pub async fn status(&self, n: u64) -> Result<Status, Failure> {
        let status: Status = self.get_json(&format!("/v1/messages/{n}/status")).await?;
        if status.number == n { Ok(status) } else { Err(not_understood()) }
    }

    /// Says what became of the received message `n`; the state it has now. The same report again changes nothing.
    pub async fn report(&self, n: u64, state: State) -> Result<State, Failure> {
        let reported: Reported = self.post(&format!("/v1/messages/{n}/state"), &Report { state }, self.times.answer).await?;
        Ok(reported.state)
    }

    /// Listens for this agent's messages, from now until the listener is dropped. Needs a tokio runtime, in which the
    /// connection is kept.
    pub fn listen(&self) -> Listener {
        let (tell, events) = mpsc::channel(1);
        let trouble = Arc::new(Mutex::new(None));
        let ear = Ear { client: self.clone(), tell, given: BTreeSet::new(), trouble: trouble.clone(), told: None };
        Listener { events, trouble, task: tokio::spawn(ear.run()).abort_handle() }
    }

    // ---- files ----------------------------------------------------------------------------------

    /// Uploads a file that [`measure`] looked at; its id, for [`NewMessage::files`]. `open` gives its bytes and is asked again
    /// for each try, because the relay takes whole files only.
    pub async fn upload(&self, file: &FileToUpload, open: impl AsyncFn() -> Result<Source, Failure>) -> Result<String, Failure> {
        let request = UploadRequest { files: vec![file.clone()] };
        request.check().map_err(|code| Failure::of(code, "the file is empty or too large, or its name cannot be shown"))?;
        let busy = Some(Instant::now() + self.times.wait);
        let given: Uploads = self.post_until("/v1/files", &request, self.times.answer, busy).await?;
        let [given] = &given.uploads[..] else { return Err(not_understood()) };
        if !valid_uuid(&given.upload) {
            return Err(not_understood());
        }
        // Its place is kept for a moment only: whoever comes later waits for another one.
        let mut tries = self.tries(busy);
        loop {
            let body = open().await?;
            match self.put(tries.token()?, &given.upload, file, body).await {
                Ok(()) => return Ok(given.upload.clone()),
                Err(miss) => {
                    let after = tries.after(miss).await;
                    // Whether it came or not: without a message that names it, an upload is nothing.
                    after.map_err(|failure| Failure { text: format!("the file {:?} was not uploaded: {failure}", file.name), unsure: false, ..failure })?;
                }
            }
        }
    }

    async fn put(&self, token: &Secret<String>, upload: &str, file: &FileToUpload, body: Source) -> Result<(), Miss> {
        let (moved, fault) = (Arc::new(AtomicU64::new(0)), Arc::new(Mutex::new(None)));
        let body = Pieces { body, left: file.size, hash: Sha256::new(), sha256: file.sha256.clone(), moved: moved.clone(), fault: fault.clone() };
        let body = reqwest::Body::wrap_stream(futures_util::stream::try_unfold(body, Pieces::next));
        let request = self.request(Method::PUT, &format!("/v1/files/{upload}"), Some(token)).map_err(Miss::end)?.header(CONTENT_LENGTH, file.size).body(body);
        let done = async { Reply::read(self.sent(request).await?).await?.good() };
        let done = moving(done, &moved, file.size, self.times.stall, (self.times.store)(file.size)).await.unwrap_or_else(|| Err(Miss::passing(still())));
        // The connection only says that it was cut.
        if let Some(why) = fault.lock().unwrap_or_else(PoisonError::into_inner).take() {
            return Err(Miss::end(Failure::here(why)));
        }
        let uploaded: Uploaded = done?.json().map_err(Miss::end)?;
        if uploaded.upload == upload { Ok(()) } else { Err(Miss::end(not_understood())) }
    }

    /// Fetches file `k` of message `n` into what `create` makes for it, once the relay has begun to give it. A try that breaks
    /// off drops that, and the next one gets another. What was written counts only when this gives it back: only then its size
    /// and SHA-256 are the announced ones.
    pub async fn download<S: AsyncWrite + Unpin>(&self, n: u64, k: u32, create: impl AsyncFn(&FileInfo) -> Result<S, Failure>) -> Result<(FileInfo, S), Failure> {
        let mut tries = self.tries(Some(Instant::now() + self.times.wait));
        loop {
            match self.fetch(tries.token()?, n, k, &create).await {
                Ok(done) => return Ok(done),
                Err(miss) => tries.after(miss).await?,
            }
        }
    }

    async fn fetch<S: AsyncWrite + Unpin>(&self, token: &Secret<String>, n: u64, k: u32, create: &impl AsyncFn(&FileInfo) -> Result<S, Failure>) -> Result<(FileInfo, S), Miss> {
        let request = self.request(Method::GET, &format!("/v1/messages/{n}/files/{k}"), Some(token)).map_err(Miss::end)?;
        let head = async {
            let reply = self.sent(request).await?;
            if reply.status().is_success() && speaks(&reply) {
                return Ok(reply);
            }
            Reply::read(reply).await?.good()?;
            Err(Miss::end(not_understood()))
        };
        let mut reply = timeout(self.times.answer, head).await.unwrap_or_else(|_| Err(Miss::passing(Failure::here("no answer from the relay: it is too late"))))?;
        let file = reply.headers().get(FILE_HEADER).and_then(|v| v.to_str().ok()).and_then(FileInfo::from_header);
        let good = |file: &FileInfo| file.index == k && (1..=FILE_BYTES_MAX).contains(&file.size) && valid_sha256(&file.sha256) && valid_file_name(&file.name) && reply.content_length() == Some(file.size);
        let file = file.filter(good).ok_or_else(|| Miss::end(not_understood()))?;
        let mut sink = create(&file).await.map_err(Miss::end)?;
        let failed = |why: String| Failure::here(format!("file {k} of message {n} was not fetched: {why}"));
        let unwritten = |e: std::io::Error| Miss::end(failed(format!("cannot write it: {e}")));
        let (mut got, mut hash) = (0u64, Sha256::new());
        loop {
            let piece = timeout(self.times.stall, reply.chunk()).await.map_err(|_| Miss::passing(failed(still().text)))?;
            // The relay cannot say any more why it stopped: it ends the connection.
            let Some(piece) = piece.map_err(|e| Miss::passing(failed(why(e))))? else { break };
            got += piece.len() as u64;
            hash.update(&piece);
            sink.write_all(&piece).await.map_err(unwritten)?;
        }
        if got != file.size || hex::encode(hash.finalize()) != file.sha256 {
            return Err(Miss::end(failed(format!("what came ({got} bytes) is not what was sent ({} bytes)", file.size))));
        }
        sink.flush().await.map_err(unwritten)?;
        Ok((file, sink))
    }
}

fn still() -> Failure {
    Failure::here("nothing moves any more")
}

/// The tries of one request: every request of this protocol may come twice. It is made again after a lost answer, after a
/// refusal that passes, and for a while without a connection. A token that was renewed meanwhile gets its try at once.
struct Tries<'a> {
    client: &'a Client,
    /// For a file: until then it waits while the relay is busy, which means there that it has no place.
    busy: Option<Instant>,
    /// The first try that got no connection after the last one that had one began no earlier than this.
    without: Instant,
    /// Those that had a connection.
    tried: u32,
    failed: u32,
    /// What a later try hears says nothing of the first one: the relay refuses for its switch, a token or too many requests
    /// before it looks whether the message is there already.
    unsure: bool,
    /// The last one's.
    token: Option<Secret<String>>,
}

impl Tries<'_> {
    /// The token for the next try.
    fn token(&mut self) -> Result<&Secret<String>, Failure> {
        let token = self.client.token.token().map_err(|failure| Failure { unsure: self.unsure, ..failure })?;
        Ok(self.token.insert(token))
    }

    /// Returns when it is time for the next try after `miss`, or says why there is none.
    async fn after(&mut self, miss: Miss) -> Result<(), Failure> {
        let connected = !miss.no_connection;
        self.pause(miss).await?;
        if connected {
            self.without = Instant::now();
        }
        Ok(())
    }

    async fn pause(&mut self, miss: Miss) -> Result<(), Failure> {
        let times = &self.client.times;
        self.unsure |= miss.failure.unsure;
        let over = Failure { unsure: self.unsure, ..miss.failure };
        if let (Some(Code::Busy), Some(until)) = (over.code, self.busy) {
            if Instant::now() >= until {
                return Err(over);
            }
            sleep(about(times.busy)).await;
            return Ok(());
        }
        self.failed += 1;
        self.tried += u32::from(!miss.no_connection);
        let renewed = over.is_token() && self.client.changed(self.token.as_ref());
        let enough = if miss.no_connection { self.without.elapsed() >= times.knock } else { self.tried == TRIES };
        if enough || !(miss.again || renewed) {
            return Err(over);
        }
        // A name that asks too often may go on after the first pause. The time that the relay says for it is not compared
        // with this Mac's clock, which can be another.
        if !renewed {
            let pause = times.pause(self.failed);
            // The last try without a connection comes when the time for it is over, not up to half a minute later.
            sleep(if miss.no_connection { pause.min(times.knock.saturating_sub(self.without.elapsed())) } else { pause }).await;
        }
        Ok(())
    }
}

/// What the relay would refuse in `message`, whoever sends it: its form, and a secret in its text.
pub fn check(message: &NewMessage) -> Result<(), Failure> {
    message.check().map_err(|code| {
        let text = match code {
            Code::TooLarge => "the text is too long, or there are too many receivers or files",
            Code::BadJson => "the text is not one JSON value",
            _ => "this is no message: it needs an id, receivers (each once), a text or a file, and an answer goes to one receiver",
        };
        Failure::of(code, text)
    })?;
    match secret_in(&message.text) {
        Some(found) => Err(Failure::of(Code::SecretFound, format!("the text holds {found}: it was not sent"))),
        None => Ok(()),
    }
}

// ---- files --------------------------------------------------------------------------------------

/// The filter for secrets and the one for a messenger token's pieces, on a text: what was found.
fn secret_in(text: &str) -> Option<&'static str> {
    secrets::find(text).map(secrets::Rule::text).or_else(|| looks_like(text).then_some(secrets::Rule::Jwt.text()))
}

/// The filter for secrets on a file that is read in pieces: a text file is searched, any other one is not. What a text file
/// is, the relay judges by the same rule.
pub struct Search {
    name: String,
    /// `None` before the first piece; then the scan of a text file, or nothing for any other one.
    scan: Option<Option<Scan>>,
    /// The end of the last piece, for a messenger token's beginning across two of them.
    end: Vec<u8>,
}

/// Without the text.
impl std::fmt::Debug for Search {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Search").field("name", &self.name).finish_non_exhaustive()
    }
}

impl Search {
    pub fn new(name: &str) -> Search {
        Search { name: name.to_string(), scan: None, end: Vec::new() }
    }

    fn found(&self, what: &str) -> Failure {
        Failure::of(Code::SecretFound, format!("the file {:?} holds {what}: it was not sent", self.name))
    }

    /// The next piece. The first one holds at least [`secrets::TEXT_HEAD`] bytes, or all of the file.
    pub fn piece(&mut self, piece: &[u8]) -> Result<(), Failure> {
        let Some(scan) = self.scan.get_or_insert_with(|| secrets::is_text(piece).then(Scan::new)) else { return Ok(()) };
        self.end.extend_from_slice(piece);
        let found = scan.piece(piece).map(secrets::Rule::text).or_else(|| looks_like(&String::from_utf8_lossy(&self.end)).then_some(secrets::Rule::Jwt.text()));
        if let Some(found) = found {
            return Err(self.found(found));
        }
        self.end.drain(..self.end.len().saturating_sub(OVERLAP));
        Ok(())
    }

    /// The end of the file.
    pub fn finish(&mut self) -> Result<(), Failure> {
        match self.scan.take().flatten().and_then(Scan::finish) {
            Some(found) => Err(self.found(found.text())),
            None => Ok(()),
        }
    }
}

/// Reads a file once from its beginning to its end: its size and SHA-256, for [`Client::upload`]. It goes through [`Search`]
/// here, before anything is sent.
pub async fn measure(name: &str, body: &mut (dyn AsyncRead + Send + Unpin)) -> Result<FileToUpload, Failure> {
    let (mut size, mut hash, mut search) = (0u64, Sha256::new(), Search::new(name));
    let mut buffer = vec![0u8; PIECE];
    loop {
        // Full pieces, so that the first one holds all of the beginning that is judged.
        let mut n = 0;
        while n < PIECE {
            match body.read(&mut buffer[n..]).await.map_err(|e| Failure::here(format!("cannot read the file {name:?}: {e}")))? {
                0 => break,
                more => n += more,
            }
        }
        size += n as u64;
        if size > FILE_BYTES_MAX {
            return Err(Failure::of(Code::TooLarge, format!("the file {name:?} is larger than {FILE_BYTES_MAX} bytes")));
        }
        hash.update(&buffer[..n]);
        search.piece(&buffer[..n])?;
        if n < PIECE {
            search.finish()?;
            return Ok(FileToUpload { name: name.to_string(), size, sha256: hex::encode(hash.finalize()) });
        }
    }
}

/// A file's bytes for the relay, no more and no fewer than announced. The last ones leave only when all of them had the announced
/// SHA-256, so what changed since it was measured is never a whole upload.
struct Pieces {
    body: Box<dyn AsyncRead + Send + Unpin>,
    left: u64,
    hash: Sha256,
    sha256: String,
    moved: Arc<AtomicU64>,
    /// Why there are no more bytes: it cannot be read, or it changed.
    fault: Arc<Mutex<Option<String>>>,
}

impl Pieces {
    async fn next(self) -> std::io::Result<Option<(Bytes, Pieces)>> {
        let fault = self.fault.clone();
        let piece = self.piece().await;
        if let Err(e) = &piece {
            *fault.lock().unwrap_or_else(PoisonError::into_inner) = Some(clean(&e.to_string()));
        }
        piece
    }

    async fn piece(mut self) -> std::io::Result<Option<(Bytes, Pieces)>> {
        if self.left == 0 {
            return Ok(None);
        }
        let changed = || std::io::Error::other("it changed since it was measured");
        let mut piece = vec![0u8; PIECE.min(usize::try_from(self.left).unwrap_or(PIECE))];
        let n = self.body.read(&mut piece).await?;
        if n == 0 {
            return Err(changed());
        }
        piece.truncate(n);
        self.hash.update(&piece);
        self.left -= n as u64;
        if self.left == 0 {
            let more = self.body.read(&mut [0u8]).await? > 0;
            if more || hex::encode(self.hash.finalize_reset()) != self.sha256 {
                return Err(changed());
            }
        }
        self.moved.fetch_add(n as u64, Ordering::Relaxed);
        Ok(Some((Bytes::from(piece), self)))
    }
}

/// `work` to its end, or `None` once `moved` stood still for `stall`, and for `store` when all `size` bytes moved.
async fn moving<T>(work: impl Future<Output = T>, moved: &AtomicU64, size: u64, stall: Duration, store: Duration) -> Option<T> {
    tokio::pin!(work);
    let mut before = moved.load(Ordering::Relaxed);
    loop {
        tokio::select! {
            done = &mut work => return Some(done),
            () = sleep(if before < size { stall } else { store }) => {
                let now = moved.load(Ordering::Relaxed);
                if now == before {
                    return None;
                }
                before = now;
            }
        }
    }
}

// ---- listening ----------------------------------------------------------------------------------

/// This agent's messages as they come. Dropping it ends its connection.
pub struct Listener {
    events: mpsc::Receiver<Result<Event, Failure>>,
    trouble: Arc<Mutex<Option<Failure>>>,
    task: tokio::task::AbortHandle,
}

impl Listener {
    /// The next event: `hello` at each new connection, a message, `withdrawn`, `paused`, and `bye` when the owner switched
    /// the messenger off. Signs of life and what this program does not know are left out, and so is a message that this
    /// listener gave before, unless it was `withdrawn` since; the first listener after a restart gets it once more, with
    /// `again`.
    ///
    /// A lost connection comes back by itself. An `Err` is what does not pass alone:
    ///
    /// - The token is refused or missing. This is told once; the next call then waits until the token's file holds another
    ///   token, and goes on with that one.
    /// - `elsewhere`: another program listens for this name now. This listener has ended, whatever becomes of the token, and
    ///   every later call says the same at once. Only a new [`Client::listen`] takes the name back.
    ///
    /// Nothing is lost when the call is given up and made again (`tokio::select!`).
    pub async fn next(&mut self) -> Result<Event, Failure> {
        match self.events.recv().await {
            Some(event) => event,
            // The task has ended before this listener: another program has the name.
            None => Err(self.trouble().unwrap_or_else(|| Failure::here("the listener has ended"))),
        }
    }

    /// Why there is no connection at this moment, if there is none.
    pub fn trouble(&self) -> Option<Failure> {
        self.trouble.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// How a listener's connection ended.
enum End {
    /// Nobody asks for events any more.
    Dropped,
    /// It comes back after a pause; `held` when it stood for a while.
    Lost { failure: Failure, held: bool },
    /// It comes back only with another token than this one.
    Stopped { failure: Failure, token: Option<Secret<String>> },
    /// Another program listens for this name: it does not come back.
    Elsewhere(Failure),
}

/// The listener's connection, in a task of its own.
struct Ear {
    client: Client,
    tell: mpsc::Sender<Result<Event, Failure>>,
    /// The numbers of the messages that the caller was given, and that were not taken back.
    given: BTreeSet<u64>,
    trouble: Arc<Mutex<Option<Failure>>>,
    /// The last refusal that the caller heard of.
    told: Option<Code>,
}

impl Ear {
    async fn run(mut self) {
        let mut lost = 0;
        loop {
            match self.connection().await {
                End::Dropped => return,
                End::Lost { failure, held } => {
                    self.set_trouble(Some(failure.clone()));
                    // What is neither the network's nor passes by itself, the caller hears of once.
                    let news = failure.code.filter(|c| !c.passes() && !matches!(c, Code::Off | Code::Unknown) && self.told != Some(*c));
                    if news.is_some() {
                        self.told = news;
                        if self.tell.send(Err(failure)).await.is_err() {
                            return;
                        }
                    }
                    lost = if held { 1 } else { lost + 1 };
                    sleep(self.client.times.pause(lost)).await;
                }
                End::Stopped { failure, token } => {
                    self.set_trouble(Some(failure.clone()));
                    if !self.client.changed(token.as_ref()) {
                        if self.tell.send(Err(failure)).await.is_err() {
                            return;
                        }
                        while !self.client.changed(token.as_ref()) {
                            sleep(self.client.times.look).await;
                        }
                    }
                    lost = 0;
                }
                End::Elsewhere(failure) => {
                    self.set_trouble(Some(failure.clone()));
                    let _ = self.tell.send(Err(failure)).await;
                    return;
                }
            }
        }
    }

    fn set_trouble(&self, now: Option<Failure>) {
        *self.trouble.lock().unwrap_or_else(PoisonError::into_inner) = now;
    }

    /// One connection, from its request to its end.
    async fn connection(&mut self) -> End {
        let token = match self.client.token.token() {
            Ok(token) => token,
            Err(failure) => return End::Stopped { failure, token: None },
        };
        let (times, mut since) = (self.client.times, None::<Instant>);
        let lost = |text: &str, since: Option<Instant>| End::Lost { failure: Failure::here(format!("the connection to the relay is gone: {text}")), held: since.is_some_and(|s| s.elapsed() >= times.pause_max) };
        let request = match self.client.request(Method::GET, "/v1/listen", Some(&token)) {
            Ok(request) => request,
            Err(failure) => return End::Stopped { failure, token: Some(token) },
        };
        if let Err(no) = self.client.way().await {
            // Also what lasts: a listener stays for days, and somebody may have put it right.
            return lost(&no.why, None);
        }
        let reply = match timeout(times.answer, request.send()).await {
            Err(_) => return lost("no answer in time", None),
            Ok(Err(e)) => return lost(&self.client.reason(&e).unwrap_or_else(|| why(e)), None),
            Ok(Ok(reply)) => reply,
        };
        if reply.status() != StatusCode::OK {
            let refused = match timeout(times.answer, Reply::read(reply)).await {
                Ok(Ok(reply)) => reply.refusal().map(|miss| miss.failure),
                _ => None,
            };
            return match refused {
                Some(failure) if failure.is_token() => End::Stopped { failure, token: Some(token) },
                Some(failure) => End::Lost { failure, held: false },
                None => lost("its answer was cut", None),
            };
        }
        if !speaks(&reply) {
            return End::Lost { failure: other_version(), held: false };
        }
        let mut lines = Lines { reply, buffer: Vec::new(), looked: 0 };
        loop {
            let line = match lines.next(times.silence).await {
                Ok(line) => line,
                Err(text) => return lost(&text, since),
            };
            let event = match serde_json::from_slice::<Event>(&line) {
                Ok(event) => event,
                // JSON of a form that this program does not know is a newer relay's; anything else is a damaged connection.
                Err(_) if serde_json::from_slice::<serde::de::IgnoredAny>(&line).is_ok() => Event::Unknown,
                Err(_) => return lost("it sent something that is no event", since),
            };
            match &event {
                // It comes again when the owner releases its sender.
                Event::Withdrawn { number } => {
                    self.given.remove(number);
                }
                Event::Tick | Event::Unknown => continue,
                Event::Message(message) if self.given.contains(&message.number) => continue,
                Event::Hello { .. } => {
                    since = Some(Instant::now());
                    self.told = None;
                    self.set_trouble(None);
                }
                Event::Bye { code } if *code != Code::Off => {
                    let failure = Failure::of(*code, bye(*code));
                    return match code {
                        Code::Elsewhere => End::Elsewhere(failure),
                        _ if failure.is_token() => End::Stopped { failure, token: Some(token) },
                        _ => lost(&failure.text, since),
                    };
                }
                _ => {}
            }
            let (number, off) = (if let Event::Message(m) = &event { Some(m.number) } else { None }, matches!(event, Event::Bye { .. }));
            if self.tell.send(Ok(event)).await.is_err() {
                return End::Dropped;
            }
            self.given.extend(number);
            if off {
                return End::Lost { failure: Failure::of(Code::Off, bye(Code::Off)), held: false };
            }
        }
    }
}

/// The reason in a listener's last line, for a person: the line holds the code alone.
fn bye(code: Code) -> &'static str {
    match code {
        Code::Elsewhere => "another program listens for this name now",
        Code::TokenEnded => "the token has ended: the owner renews it with ai-env messenger tokens",
        Code::TokenReplaced => "a newer token of this name was shown: this one has ended",
        Code::TokenRevoked => "the owner revoked this name",
        Code::TokenRefused => "the relay does not take this token",
        Code::Off => "the messenger is switched off",
        _ => "the relay ended it",
    }
}

/// The lines of a listener's connection.
struct Lines {
    reply: Response,
    buffer: Vec<u8>,
    /// How much of the buffer has no line end.
    looked: usize,
}

impl Lines {
    /// The next line, without its end; why there is none otherwise. Each byte is a sign of life.
    async fn next(&mut self, silence: Duration) -> Result<Vec<u8>, String> {
        loop {
            if let Some(at) = self.buffer[self.looked..].iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buffer.drain(..=self.looked + at).collect();
                line.pop();
                self.looked = 0;
                return Ok(line);
            }
            self.looked = self.buffer.len();
            if self.looked > ANSWER_MAX {
                return Err(format!("a line is longer than {ANSWER_MAX} bytes"));
            }
            match timeout(silence, self.reply.chunk()).await {
                Err(_) => return Err("no sign of life".to_string()),
                Ok(Err(e)) => return Err(why(e)),
                Ok(Ok(None)) => return Err("the relay ended it".to_string()),
                Ok(Ok(Some(piece))) => self.buffer.extend_from_slice(&piece),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::stand_in::server::{cut, date, file, json, of_host, refusal, relays, relays_own, relays_own_made_at, stuck, takes_files, Answer, Asked, Server};
    use super::*;
    use crate::temp_values::{random_alnum, random_hex, random_uuid, temp_jwt};
    use crate::wire::time::unix_now;
    use ai_env_messenger::wire::Kind;

    const ID: &str = "0199a1b2-0000-7000-8000-000000000001";
    use ai_env_worker::certs::pem;
    use ai_env_worker::tls::relay_provider;
    use serde_json::{json, Value};

    /// A token's text that a test can change, and how often it was asked for.
    struct Held(Mutex<String>, AtomicU64);

    impl Held {
        fn new() -> Arc<Held> {
            Arc::new(Held(Mutex::new(random_alnum(40)), AtomicU64::new(0)))
        }

        fn text(&self) -> String {
            self.0.lock().unwrap().clone()
        }

        fn renew(&self) {
            *self.0.lock().unwrap() = random_alnum(40);
        }
    }

    impl TokenSource for Held {
        fn token(&self) -> Result<Secret<String>, Failure> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Ok(Secret::new(self.text()))
        }
    }

    fn quick() -> Times {
        Times::quick()
    }

    fn relay_at(server: &Server) -> Relay {
        Relay { address: server.address.ip(), port: server.address.port(), relay_id: "ai-env-relay".to_string(), authority: pem("CERTIFICATE", &server.authority) }
    }

    async fn relay(answer: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> Server {
        Server::start(relays_own(), relay_provider(), answer).await
    }

    async fn with_times(times: Times, answer: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> (Server, Client, Arc<Held>) {
        let (server, held) = (relay(answer).await, Held::new());
        let client = Client::with(&relay_at(&server), held.clone(), times).unwrap();
        (server, client, held)
    }

    async fn client_of(answer: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> (Server, Client, Arc<Held>) {
        with_times(quick(), answer).await
    }

    async fn until(is: impl Fn() -> bool) {
        while !is() {
            sleep(Duration::from_millis(5)).await;
        }
    }

    fn new_message() -> NewMessage {
        NewMessage { id: uuid::Uuid::now_v7().to_string(), to: vec!["vm-1".to_string()], kind: Kind::Text, text: "please build".to_string(), reply_to: None, files: Vec::new() }
    }

    fn delivery(number: u64, again: bool) -> Value {
        json!({"number": number, "from": "lead", "kind": "text", "text": format!("text {number}"), "stored_at": 1, "state": "stored", "again": again})
    }

    // ---- requests -------------------------------------------------------------------------------

    #[tokio::test]
    async fn each_request_has_its_path_the_version_and_the_token_and_its_answer_is_read() {
        let (server, client, held) = client_of(|_, asked| match asked.line.as_str() {
            "POST /v1/present" => json(200, &json!({"name": "lead", "now": 5, "exp": 9, "waiting": 2})),
            "POST /v1/messages" => json(200, &json!({"number": 7, "stored_at": 1, "expires_at": 2})),
            "GET /v1/messages/7" => json(200, &delivery(7, false)),
            "GET /v1/messages/7/status" => json(200, &json!({"number": 7, "stored_at": 1, "receivers": [{"name": "vm-1", "state": "handed", "since": 3}]})),
            "POST /v1/messages/7/state" => json(200, &json!({"state": "confirmed"})),
            other => panic!("{other}"),
        })
        .await;
        assert_eq!(client.present(Some(ID)).await.unwrap(), Presented { name: "lead".to_string(), now: 5, exp: 9, waiting: 2 });
        let message = new_message();
        assert_eq!(client.send(&message).await.unwrap(), Stored { number: 7, stored_at: 1, expires_at: 2 });
        assert_eq!(client.get(7).await.unwrap().text, "text 7");
        assert_eq!(client.status(7).await.unwrap().receivers[0].state, State::Handed);
        assert_eq!(client.report(7, State::Handed).await.unwrap(), State::Confirmed, "the relay's word counts");
        let asked = server.asked();
        assert_eq!((asked[0].json(), asked[1].json(), asked[4].json()), (json!({"fresh": ID}), serde_json::to_value(&message).unwrap(), json!({"state": "handed"})));
        for one in &asked {
            assert_eq!((one.header("ai-env-msg"), one.header("authorization")), (Some("1"), Some(format!("Bearer {}", held.text()).as_str())), "{}", one.line);
            assert_eq!(one.header("host"), Some(format!("ai-env-relay:{}", server.address.port()).as_str()));
        }
        assert_eq!(held.1.load(Ordering::SeqCst), 5, "the token is asked for anew for each request");
    }

    #[tokio::test]
    async fn nothing_is_sent_before_the_relay_showed_its_own_certificate() {
        let ok = |_: usize, _: &Asked| json(200, &json!({"name": "lead", "now": 5, "exp": 9, "waiting": 0}));
        let present = |relay: Relay| async move { Client::with(&relay, Held::new(), quick()).unwrap().present(None).await };
        // Another authority than the one in relay.json.
        let (server, other) = (relay(ok).await, relays_own());
        let failure = present(Relay { authority: pem("CERTIFICATE", &other.authority), ..relay_at(&server) }).await;
        assert!(failure.unwrap_err().text.contains("invalid peer certificate"));
        assert!(server.asked().is_empty());
        assert!(present(relay_at(&server)).await.is_ok(), "with its own authority the same server answers");
        // Another name, under an authority that is trusted.
        let server = Server::start(of_host("ai-env-relay.example"), relay_provider(), ok).await;
        assert!(present(relay_at(&server)).await.unwrap_err().text.contains("invalid peer certificate"));
        assert!(server.asked().is_empty());
        let server = Server::start(of_host(RELAY_DNS), relay_provider(), ok).await;
        assert!(present(relay_at(&server)).await.is_ok());
        // A server without the hybrid key exchange.
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519, rustls::crypto::aws_lc_rs::kx_group::SECP384R1];
        let server = Server::start(relays_own(), classical, ok).await;
        assert!(present(relay_at(&server)).await.is_err());
        assert!(server.asked().is_empty());
    }

    #[tokio::test]
    async fn a_lost_answer_and_a_refusal_that_passes_are_asked_for_again_with_the_same_message() {
        let (server, client, _) = client_of(|at, _| match at {
            0 => Answer::Raw(Vec::new()),
            1 => Answer::Raw(b"HTTP/1.1 200 X\r\nai-env-msg: 1\r\ncontent-length: 40\r\n\r\n{\"number\":".to_vec()),
            2 => refusal(Code::StoreFault, "S3 did not take it"),
            _ => json(200, &json!({"number": 7, "stored_at": 1, "expires_at": 2})),
        })
        .await;
        assert_eq!(client.send(&new_message()).await.unwrap().number, 7);
        let asked = server.asked();
        assert_eq!(asked.len(), 4);
        assert!(asked.iter().all(|a| a.body == asked[0].body), "the same bytes, and so the same id");
    }

    /// The relay may have the message, and an agent that believes otherwise writes it once more with a new id.
    #[tokio::test]
    async fn a_send_whose_answer_was_lost_is_unsure_whatever_the_next_one_says() {
        let open = "it is not known whether the message was stored";
        for code in [Code::Off, Code::TokenReplaced, Code::TokenRevoked, Code::Busy, Code::NotAllowed, Code::StoreFault] {
            let (server, client, _) = client_of(move |at, _| if at == 0 { Answer::Raw(Vec::new()) } else { refusal(code, "nothing was sent") }).await;
            let failure = client.send(&new_message()).await.unwrap_err();
            assert!(failure.unsure && failure.code == Some(code) && failure.text.contains(open) && server.asked().len() > 1, "{failure:?}");
        }
        // Answers that do not say what became of it: none at all, a strange one, one of another version, a store that failed.
        type Case = Box<dyn Fn() -> Answer + Send + Sync>;
        let whole = |status, headers: Vec<(&'static str, String)>, body: &'static str| -> Case { Box::new(move || Answer::Whole(status, headers.clone(), body.into())) };
        let cases: Vec<Case> = vec![Box::new(|| Answer::Raw(Vec::new())), whole(200, relays(), "{}"), whole(502, relays(), "x"), whole(200, Vec::new(), "{}"), Box::new(|| refusal(Code::StoreFault, "send it again"))];
        for answer in cases {
            let (_server, client, _) = client_of(move |_, _| answer()).await;
            let failure = client.send(&new_message()).await.unwrap_err();
            assert!(failure.unsure && failure.text.contains(open), "{failure:?}");
        }
        // A refusal at the first try, and a connection that never stood: nothing was stored.
        for code in [Code::Off, Code::TokenReplaced, Code::Busy, Code::Paused] {
            let (_server, client, _) = client_of(move |_, _| refusal(code, "no")).await;
            let failure = client.send(&new_message()).await.unwrap_err();
            assert_eq!((failure.unsure, failure.text.as_str()), (false, "no"), "{code:?}");
        }
        let (server, client, _) = client_of(|_, _| panic!("asked")).await;
        let other = Client::quick(&Relay { authority: pem("CERTIFICATE", &relays_own().authority), ..relay_at(&server) }, client.token.clone());
        assert!(!other.send(&new_message()).await.unwrap_err().unsure);
        // The token's file went away between two tries.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lead.jwt");
        std::fs::write(&path, random_alnum(50)).unwrap();
        let (_server, client, _) = client_of({ let path = path.clone(); move |_, _| { std::fs::remove_file(&path).unwrap(); Answer::Raw(Vec::new()) } }).await;
        let failure = client.holder(Arc::new(TokenFile(path))).send(&new_message()).await.unwrap_err();
        assert!(failure.unsure && failure.text.contains("there is no token here"), "{failure:?}");
    }

    /// The repeat is the same start: the relay carries it out once.
    #[tokio::test]
    async fn a_fresh_start_is_repeated_with_its_own_id() {
        let (server, client, _) = client_of(|at, _| if at == 0 { Answer::Raw(Vec::new()) } else { json(200, &json!({"name": "lead", "now": 5, "exp": 9, "waiting": 0})) }).await;
        assert!(client.present(Some(ID)).await.is_ok());
        assert_eq!(server.asked().iter().map(Asked::json).collect::<Vec<_>>(), [json!({"fresh": ID}), json!({"fresh": ID})]);
        assert_eq!(client.present(Some("again")).await.unwrap_err().code, Some(Code::BadRequest));
        assert_eq!(server.asked().len(), 2, "not sent");
    }

    /// The relay reads and copies the files first, which can take longer than any other request may.
    #[tokio::test]
    async fn a_message_with_files_has_more_time_than_the_relay_takes_for_it() {
        let stored = |_: usize, _: &Asked| Answer::Late(Duration::from_millis(1_500), Box::new(json(200, &json!({"number": 7, "stored_at": 1, "expires_at": 2}))));
        let times = Times { answer: Duration::from_millis(500), ..quick() };
        let (server, client, _) = with_times(times, stored).await;
        assert_eq!(client.send(&NewMessage { files: vec![random_uuid()], ..new_message() }).await.unwrap().number, 7);
        assert_eq!(server.asked().len(), 1);
        let (_server, client, _) = with_times(times, stored).await;
        assert!(client.send(&new_message()).await.unwrap_err().unsure);
        // 20 s for the body, 5 s for its place in memory, then up to 120 s of work.
        assert!(Times::default().files > Duration::from_secs(20 + 5 + 120));
    }

    #[tokio::test]
    async fn a_status_of_another_message_is_no_answer() {
        let (_server, client, _) = client_of(|_, _| json(200, &json!({"number": 8, "stored_at": 1, "receivers": []}))).await;
        assert_eq!(client.status(7).await.unwrap_err(), not_understood());
        assert_eq!(client.status(8).await.unwrap().number, 8);
    }

    /// Requests that follow each other share a connection. The relay ends one that asked nothing for 5 s, and a request into
    /// that end would be lost, so this side gives it up before.
    #[tokio::test]
    async fn a_connection_that_asked_nothing_for_some_seconds_is_not_used_again() {
        let (server, client, _) = client_of(|_, _| json(200, &delivery(7, false))).await;
        client.get(7).await.unwrap();
        client.get(7).await.unwrap();
        assert_eq!(server.connected(), 1);
        sleep(Duration::from_millis(4_200)).await;
        client.get(7).await.unwrap();
        assert_eq!(server.connected(), 2);
    }

    #[tokio::test]
    async fn a_request_is_given_up_after_a_few_tries_and_at_once_when_nothing_passes() {
        let (server, client, _) = client_of(|_, _| Answer::Raw(Vec::new())).await;
        let failure = client.waiting().await.unwrap_err();
        assert!(failure.code.is_none() && failure.text.starts_with("no answer from the relay: "), "{failure:?}");
        assert_eq!(server.asked().len(), TRIES as usize);
        for code in [Code::NotAllowed, Code::Paused, Code::TokenRefused, Code::Off, Code::BadRequest] {
            let (server, client, _) = client_of(move |_, _| refusal(code, "no")).await;
            assert_eq!(client.waiting().await.unwrap_err().code, Some(code));
            assert_eq!(server.asked().len(), 1, "{code:?}");
        }
        // A name that asks too often rests for a moment, whatever this Mac's clock makes of the time that the relay says.
        let until = unix_now() + 600;
        let busy = move || json(429, &json!({"error": {"code": "busy", "text": "too many", "name": "vm-1", "until": until}}));
        let (server, client, _) = client_of(move |_, _| busy()).await;
        let failure = client.waiting().await.unwrap_err();
        assert_eq!((failure.code, failure.name.as_deref(), failure.until), (Some(Code::Busy), Some("vm-1"), Some(until)));
        assert_eq!(server.asked().len(), TRIES as usize);
        let (server, client, _) = client_of(move |n, _| if n == 0 { busy() } else { json(200, &json!({"messages": [], "more": false})) }).await;
        assert!(client.waiting().await.unwrap().is_empty());
        assert_eq!(server.asked().len(), 2);
    }

    /// The relay's port is shut while it starts anew, and as long as the messenger is off.
    #[tokio::test]
    async fn a_shut_port_is_tried_for_its_time_and_named_as_what_it_can_be() {
        // Nobody listens there any more, and the open connection keeps the port from every other test.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let shut = listener.local_addr().unwrap();
        let _open = (std::net::TcpStream::connect(shut).unwrap(), listener.accept().unwrap());
        drop(listener);
        let relay = Relay { address: shut.ip(), port: shut.port(), relay_id: "ai-env-relay".to_string(), authority: pem("CERTIFICATE", &relays_own().authority) };
        let knock = Duration::from_millis(300);
        let client = Client::with(&relay, Held::new(), Times { pause: Duration::from_secs(30), pause_max: Duration::from_secs(30), knock, ..quick() }).unwrap();
        let started = Instant::now();
        let failure = client.send(&new_message()).await.unwrap_err();
        assert!(!failure.unsure && failure.code.is_none(), "{failure:?}");
        assert!(failure.text.starts_with("no answer from the relay: ") && failure.text.contains("the messenger is off") && failure.text.ends_with("ai-env messenger on"), "{failure}");
        assert!((knock..Duration::from_secs(20)).contains(&started.elapsed()), "{:?}: no pause of half a minute before the last try", started.elapsed());
        // One that is there and says nothing is not off.
        let (_server, client, _) = client_of(|_, _| Answer::Raw(Vec::new())).await;
        assert!(!client.waiting().await.unwrap_err().text.contains("messenger is off"));
    }

    #[tokio::test]
    async fn a_late_answer_ends_the_request() {
        let (server, client, _) = with_times(Times { answer: Duration::from_millis(1_500), ..quick() }, |_, _| Answer::Silent).await;
        let started = Instant::now();
        let failure = client.get(1).await.unwrap_err();
        assert!(failure.text.contains("too late") || failure.text.contains("in time"), "{failure}");
        assert!(started.elapsed() < Duration::from_secs(15), "{:?}", started.elapsed());
        assert!(server.asked().len() <= TRIES as usize);
    }

    #[tokio::test]
    async fn a_wrong_answer_is_a_failure_and_never_shown() {
        let token = random_alnum(40);
        let link = format!("https://messages.s3.eu-central-1.amazonaws.com/x?X-Amz-Signature={}", random_hex(64));
        let whole = |status, headers: Vec<(&'static str, String)>, body: &str| Answer::Whole(status, headers, body.as_bytes().to_vec());
        type Case = (&'static str, Box<dyn Fn() -> Answer + Send + Sync>);
        let jwt = temp_jwt() + &random_alnum(200);
        let cases: Vec<Case> = vec![
            ("is not one to this request", Box::new(move || whole(200, relays(), "<html>"))),
            ("is not one to this request", Box::new(|| json(200, &json!({"number": 7})))),
            ("is not one to this request", Box::new(|| json(200, &delivery(8, false)))),
            ("another version of the messenger", Box::new(move || whole(200, Vec::new(), &delivery(7, false).to_string()))),
            ("another version of the messenger", Box::new(move || whole(200, vec![("ai-env-msg", "2".to_string())], &delivery(7, false).to_string()))),
            ("answered HTTP 502 without a reason", Box::new(move || whole(502, relays(), "bad gateway"))),
            ("answered HTTP 302 without a reason", Box::new(move || whole(302, [relays(), vec![("location", "/v1/elsewhere".to_string())]].concat(), ""))),
            ("is longer than", Box::new(move || whole(200, relays(), &" ".repeat(ANSWER_MAX + 1)))),
            ("holds a link", Box::new({ let link = link.clone(); move || refusal(Code::BadRequest, &format!("see {link}")) })),
            ("eyJ[redacted", Box::new({ let jwt = jwt.clone(); move || refusal(Code::BadRequest, &format!("bad\n{jwt}")) })),
        ];
        for (says, answer) in cases {
            let (server, client, held) = client_of(move |_, _| answer()).await;
            *held.0.lock().unwrap() = token.clone();
            let failure = client.get(7).await.unwrap_err();
            assert!(failure.text.contains(says), "{says}: {failure}");
            assert!(![&token, &link, &jwt].iter().any(|secret| format!("{failure:?}").contains(secret.as_str())), "{failure:?}");
            assert!(!failure.text.contains('\n') && server.lines() == ["GET /v1/messages/7"], "{:?}", server.lines());
        }
    }

    #[tokio::test]
    async fn what_a_newer_relay_adds_breaks_nothing() {
        let (_server, client, _) = client_of(|_, asked| match asked.line.as_str() {
            "GET /v1/messages/7" => json(200, &json!({"number": 7, "from": "lead", "kind": "drawing", "text": "x", "stored_at": 1, "state": "dreaming", "colour": "blue"})),
            _ => json(418, &json!({"error": {"code": "asleep", "text": "later", "hint": 1}, "more": []})),
        })
        .await;
        let message = client.get(7).await.unwrap();
        assert_eq!((message.kind, message.state), (Kind::Unknown, Some(State::Unknown)));
        let failure = client.get(8).await.unwrap_err();
        assert_eq!((failure.code, failure.text.as_str()), (Some(Code::Unknown), "later"));
    }

    #[tokio::test]
    async fn the_relays_clock_is_read_from_any_answer_and_without_the_token() {
        let (server, client, held) = client_of(|at, _| match at {
            0 => Answer::Raw(Vec::new()),
            _ => Answer::Whole(401, vec![("date", date(1_800_000_000))], Vec::new()),
        })
        .await;
        assert_eq!(client.clock().await.unwrap(), 1_800_000_000);
        assert_eq!(held.1.load(Ordering::SeqCst), 0);
        assert!(server.asked().iter().all(|a| a.header("authorization").is_none()));
        let (_server, client, _) = client_of(|_, _| Answer::Whole(401, Vec::new(), Vec::new())).await;
        assert!(matches!(client.clock().await, Err(NoClock::Silent(failure)) if failure.text.contains("does not say its time")));
    }

    /// The dates in the relay's certificate say that a clock is wrong before any answer could.
    #[tokio::test]
    async fn a_certificate_outside_its_dates_is_no_silence() {
        let day = 86_400;
        for (made, good) in [(unix_now() + 2 * day, false), (unix_now() - 398 * day, false), (unix_now() - 396 * day, true)] {
            let server = Server::start(relays_own_made_at(made), relay_provider(), |_, _| json(200, &json!({}))).await;
            let clock = Client::with(&relay_at(&server), Held::new(), quick()).unwrap().clock().await;
            assert!(if good { clock.is_ok() } else { matches!(clock, Err(NoClock::Certificate(_))) }, "{clock:?}");
        }
        // Any other fault of a certificate says nothing of a clock.
        let server = relay(|_, _| panic!("asked")).await;
        let other = Relay { authority: pem("CERTIFICATE", &relays_own().authority), ..relay_at(&server) };
        assert!(matches!(Client::with(&other, Held::new(), quick()).unwrap().clock().await, Err(NoClock::Silent(_))));
    }

    #[test]
    fn an_http_date_is_read_in_its_one_form() {
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        for bad in ["", "Sun, 06 Nov 1994 08:49:37", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994", "Sun, 06 Mai 1994 08:49:37 GMT", "Sun, 6 Nov 1994 08:49:37 GMT"] {
            assert_eq!(http_date(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn a_token_that_was_renewed_meanwhile_gets_its_try_at_once() {
        let held = Held::new();
        let server = relay({
            let held = held.clone();
            move |at, _| {
                if at == 0 {
                    held.renew();
                    return refusal(Code::TokenReplaced, "a newer one was shown");
                }
                json(200, &delivery(7, false))
            }
        })
        .await;
        // The pause of any other try is longer than this test waits.
        let long = Duration::from_secs(60);
        let client = Client::with(&relay_at(&server), held.clone(), Times { pause: long, pause_max: long, ..quick() }).unwrap();
        assert_eq!(timeout(Duration::from_secs(20), client.get(7)).await.expect("no pause").unwrap().number, 7);
        let asked = server.asked();
        assert!(asked.len() == 2 && asked[0].header("authorization") != asked[1].header("authorization"));
    }

    #[tokio::test]
    async fn a_message_that_the_relay_would_refuse_is_not_sent() {
        let (server, client, _) = client_of(|_, _| panic!("asked")).await;
        let secret = format!("the {} {}", "password:", random_alnum(24));
        for (code, message) in [
            (Code::BadRequest, NewMessage { to: Vec::new(), ..new_message() }),
            (Code::TooLarge, NewMessage { text: "a".repeat(ai_env_messenger::limits::TEXT_MAX + 1), ..new_message() }),
            (Code::BadJson, NewMessage { kind: Kind::Json, ..new_message() }),
            (Code::SecretFound, NewMessage { text: secret.clone(), ..new_message() }),
            (Code::TooLarge, NewMessage { text: "\u{1}".repeat(ai_env_messenger::limits::TEXT_MAX), ..new_message() }),
        ] {
            let failure = client.send(&message).await.unwrap_err();
            assert_eq!(failure.code, Some(code), "{failure}");
            assert!(!failure.text.contains(&secret[14..]));
        }
        assert!(server.asked().is_empty());
    }

    #[tokio::test]
    async fn the_list_of_what_waits_is_read_to_its_end_and_must_rise() {
        let head = |n: u64| json!({"number": n, "from": "lead", "kind": "text", "size": 1, "files": 0, "stored_at": 1, "state": "stored"});
        let (server, client, _) = client_of(move |_, asked| match asked.line.as_str() {
            "GET /v1/messages?state=waiting" => json(200, &json!({"messages": [head(3), head(9)], "more": true})),
            "GET /v1/messages?state=waiting&after=9" => json(200, &json!({"messages": [head(10)], "more": false})),
            other => panic!("{other}"),
        })
        .await;
        assert_eq!(client.waiting().await.unwrap().iter().map(|h| h.number).collect::<Vec<_>>(), [3, 9, 10]);
        assert_eq!(server.asked().len(), 2);
        for messages in [vec![head(3), head(3)], vec![head(9), head(3)], vec![]] {
            let (_server, client, _) = client_of(move |_, _| json(200, &json!({"messages": messages, "more": true}))).await;
            assert_eq!(client.waiting().await.unwrap_err(), not_understood());
        }
    }

    #[test]
    fn a_token_file_is_read_each_time_and_must_hold_a_token() {
        let dir = tempfile::tempdir().unwrap();
        let file = TokenFile(dir.path().join("lead.jwt"));
        assert!(file.token().err().unwrap().text.contains("there is no token here"));
        for one in [random_alnum(50), random_alnum(60)] {
            std::fs::write(&file.0, format!("{one}\n")).unwrap();
            assert_eq!(file.token().unwrap().expose(), &one);
        }
        for bad in [String::new(), format!("{} {}", random_alnum(9), random_alnum(9)), random_alnum(TOKEN_MAX + 1)] {
            std::fs::write(&file.0, &bad).unwrap();
            let failure = file.token().err().unwrap();
            assert!(failure.text.contains("holds no token") && (bad.is_empty() || !failure.text.contains(&bad)), "{failure}");
        }
    }

    #[test]
    fn the_pauses_grow_to_half_a_minute_and_differ() {
        let times = Times::default();
        for (n, seconds) in [(1, 1.0), (2, 2.0), (3, 4.0), (5, 16.0), (6, 30.0), (60, 30.0)] {
            let some: Vec<f64> = (0..50).map(|_| times.pause(n).as_secs_f64()).collect();
            assert!(some.iter().all(|s| (seconds * 0.75..=seconds * 1.25).contains(s)), "{n}: {some:?}");
            assert!(some.iter().any(|s| (s - some[0]).abs() > seconds * 0.01), "{n}: no chance in it");
        }
        assert_eq!((times.silence, times.connect, times.look), (Duration::from_secs(60), Duration::from_secs(20), Duration::from_secs(5)));
    }

    // ---- files ----------------------------------------------------------------------------------

    fn announced(bytes: &[u8]) -> FileToUpload {
        FileToUpload { name: "a.bin".to_string(), size: bytes.len() as u64, sha256: hex::encode(Sha256::digest(bytes)) }
    }

    /// Uploads the file that `measured` was, whose bytes are `sent` by now; and how often it was opened.
    async fn upload(client: &Client, measured: &[u8], sent: &[u8]) -> (Result<String, Failure>, usize) {
        let opened = std::cell::Cell::new(0);
        let end = client
            .upload(&announced(measured), async || {
                opened.set(opened.get() + 1);
                Ok(Box::new(std::io::Cursor::new(sent.to_vec())) as Source)
            })
            .await;
        (end, opened.get())
    }

    /// A relay that has a place, and answers `of_put` to the bytes: to each try by its number, from 0.
    async fn taking(times: Times, of_put: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> (Server, Client, Arc<Held>) {
        let tries = AtomicU64::new(0);
        with_times(times, move |_, asked| if asked.line == "POST /v1/files" { takes_files(asked).unwrap() } else { of_put(tries.fetch_add(1, Ordering::SeqCst) as usize, asked) }).await
    }

    #[tokio::test]
    async fn a_file_goes_to_the_relay_with_its_length_and_the_token() {
        let (server, client, held) = taking(quick(), |_, asked| takes_files(asked).unwrap()).await;
        let (small, large) = (b"abc".to_vec(), crate::temp_values::random_bytes(300_000));
        for bytes in [&small, &large] {
            let (id, opened) = upload(&client, bytes, bytes).await;
            let asked = server.asked();
            let [.., place, one] = &asked[..] else { panic!("{asked:?}") };
            assert_eq!((place.line.as_str(), place.json()), ("POST /v1/files", json!({"files": [announced(bytes)]})));
            assert_eq!((one.line.as_str(), opened), (format!("PUT /v1/files/{}", id.unwrap()).as_str(), 1));
            assert!(one.body == *bytes);
            // `accept` is the HTTP client's own.
            assert_eq!(one.headers.keys().map(String::as_str).collect::<Vec<_>>(), ["accept", "ai-env-msg", "authorization", "content-length", "host"], "a length, and no chunks");
            assert_eq!((one.header("content-length"), one.header("authorization")), (Some(bytes.len().to_string().as_str()), Some(format!("Bearer {}", held.text()).as_str())));
        }
        let empty = upload(&client, b"", b"").await.0.unwrap_err();
        assert_eq!((empty.code, server.asked().len()), (Some(Code::BadRequest), 4), "an empty file is not even asked for");
        for bad in [json!({"uploads": []}), json!({"uploads": [{"upload": "../x", "expires_at": 1}]}), json!({"uploads": vec![json!({"upload": random_uuid(), "expires_at": 1}); 2]})] {
            let (server, client, _) = client_of(move |_, _| json(200, &bad)).await;
            assert_eq!((upload(&client, b"abc", b"abc").await, server.asked().len()), ((Err(not_understood()), 0), 1));
        }
    }

    #[tokio::test]
    async fn a_file_that_changed_since_it_was_measured_is_never_a_whole_upload() {
        let measured = crate::temp_values::random_bytes(200_000);
        let mut other = measured.clone();
        other[199_999] ^= 1;
        let longer = [measured.clone(), vec![1]].concat();
        for sent in [&measured[..199_999], &other[..], &longer[..], &[]] {
            let (server, client, _) = taking(quick(), |_, asked| takes_files(asked).unwrap()).await;
            let (end, opened) = upload(&client, &measured, sent).await;
            let failure = end.unwrap_err();
            assert!(failure.text.contains("it changed since it was measured") && !failure.unsure, "{failure:?}");
            assert_eq!(opened, 1, "another try would not help");
            assert!(server.asked().iter().filter(|a| a.line.starts_with("PUT ")).all(|a| !a.whole && a.body.len() < measured.len()));
        }
    }

    #[tokio::test]
    async fn an_upload_is_made_again_from_its_beginning_where_that_can_help() {
        let data = crate::temp_values::random_bytes(200_000);
        fn fault() -> Answer {
            refusal(Code::StoreFault, "The relay could not record it.")
        }
        // An answer that is lost, a store that fails: the same upload once more, all of it.
        for broken in [fault as fn() -> Answer, || Answer::Raw(Vec::new())] {
            let (server, client, _) = taking(quick(), move |at, asked| if at < 2 { broken() } else { takes_files(asked).unwrap() }).await;
            let (id, opened) = upload(&client, &data, &data).await;
            let (id, asked) = (format!("PUT /v1/files/{}", id.unwrap()), server.asked());
            assert_eq!((opened, asked.len()), (3, 4));
            assert!(asked[1..].iter().all(|a| a.line == id && a.body == data));
        }
        // It ends, though: and an upload without a message is nothing that has to be cleared up.
        let (server, client, _) = taking(quick(), move |_, _| fault()).await;
        let (end, opened) = upload(&client, &data, &data).await;
        assert_eq!((end, opened), (Err(Failure::of(Code::StoreFault, "the file \"a.bin\" was not uploaded: The relay could not record it.")), TRIES as usize));
        assert_eq!(server.asked().len(), 1 + TRIES as usize);
        for code in [Code::SecretFound, Code::FileMissing, Code::Off, Code::BadRequest] {
            let (_server, client, _) = taking(quick(), move |_, _| refusal(code, "No.")).await;
            let (end, opened) = upload(&client, &data, &data).await;
            assert_eq!((end.unwrap_err().code, opened), (Some(code), 1));
        }
        // A token that was renewed meanwhile gets its try.
        let renewed = Arc::new(Mutex::new(None::<Arc<Held>>));
        let (_server, client, held) = taking(quick(), {
            let renewed = renewed.clone();
            move |at, asked| {
                if at > 0 {
                    return takes_files(asked).unwrap();
                }
                renewed.lock().unwrap().as_ref().unwrap().renew();
                refusal(Code::TokenReplaced, "A newer token was shown.")
            }
        })
        .await;
        *renewed.lock().unwrap() = Some(held);
        assert_eq!(upload(&client, &data, &data).await.1, 2);
        // Nor does it wait for a relay that says nothing any more.
        let (_server, client, _) = taking(Times { stall: Duration::from_millis(500), store: |_| Duration::from_millis(500), ..quick() }, |_, _| Answer::Silent).await;
        let (end, opened) = upload(&client, &data, &data).await;
        assert_eq!((end.unwrap_err().text.as_str(), opened), ("the file \"a.bin\" was not uploaded: nothing moves any more", TRIES as usize));
    }

    /// The relay answers an upload only when its store has all of it, and that may take longer than a stand of the bytes may.
    #[tokio::test]
    async fn the_end_of_an_upload_may_take_longer_than_a_stand_of_its_bytes() {
        let ms = Duration::from_millis;
        for (moves, answers, size, ends) in [(0, 400, 7, false), (6, 400, 7, false), (7, 400, 7, true), (7, 5_000, 7, false), (0, 20, 7, true)] {
            let moved = AtomicU64::new(0);
            let work = async {
                moved.fetch_add(moves, Ordering::Relaxed);
                sleep(ms(answers)).await;
            };
            assert_eq!(moving(work, &moved, size, ms(100), ms(1_500)).await.is_some(), ends, "{moves} of {size}, an answer after {answers} ms");
        }
        let real = Times::default();
        assert_eq!([0, 20_000_000, FILE_BYTES_MAX].map(|size| (real.store)(size).as_secs()), [120, 320, transfer_s(FILE_BYTES_MAX)]);
    }

    /// The relay has few places. It says so before any byte moves, and whoever waits long enough gets one.
    #[tokio::test]
    async fn this_side_waits_while_the_relay_has_no_place() {
        let data = b"abc".as_slice();
        let busy = || refusal(Code::Busy, "All places for files are taken.");
        let info = json!({"index": 1, "name": "a.bin", "size": 3, "sha256": announced(data).sha256});
        let more = 2 * TRIES as usize;
        let relay = move |at: usize, asked: &Asked| match asked.line.as_str() {
            _ if at % (more + 1) < more => busy(),
            "GET /v1/messages/7/files/1" => file(&info, data),
            _ => takes_files(asked).unwrap(),
        };
        let (server, client, _) = client_of(relay).await;
        let (id, opened) = upload(&client, data, data).await;
        // Here the place was gone again when the bytes came.
        assert_eq!((id.is_ok(), opened, server.asked().len()), (true, more + 1, 2 * (more + 1)), "neither counts as a try");
        assert_eq!(client.download(7, 1, async |_| Ok(Vec::new())).await.unwrap().1, data);
        assert_eq!(server.asked().len(), 3 * (more + 1));
        // Not for ever.
        let wait = Duration::from_millis(400);
        for of_put in [false, true] {
            let times = Times { wait, busy: Duration::from_millis(20), ..quick() };
            let (server, client, _) = with_times(times, move |_, asked| if of_put && asked.line.starts_with("POST ") { takes_files(asked).unwrap() } else { busy() }).await;
            let began = Instant::now();
            assert_eq!(upload(&client, data, data).await.0.unwrap_err().code, Some(Code::Busy));
            assert!(began.elapsed() >= wait && server.asked().len() > 1);
        }
        let (_server, client, _) = with_times(Times { wait, ..quick() }, move |_, _| busy()).await;
        assert_eq!(client.download(7, 1, async |_| Ok(Vec::new())).await.unwrap_err().code, Some(Code::Busy));
        // For anything else than a file `busy` is one of the refusals that pass, or do not.
        let (server, client, _) = client_of(move |_, _| busy()).await;
        assert_eq!((client.get(1).await.unwrap_err().code, server.asked().len()), (Some(Code::Busy), TRIES as usize));
        let real = Times::default();
        assert_eq!((real.wait, real.busy, real.connect), (Duration::from_secs(600), Duration::from_secs(5), Duration::from_secs(20)));
    }

    /// File 2 of message 7.
    fn of_message(bytes: &[u8]) -> Value {
        json!({"index": 2, "name": "b.md", "size": bytes.len(), "sha256": hex::encode(Sha256::digest(bytes))})
    }

    /// What a file is written into: it says when it is dropped.
    struct Sink(Vec<u8>, Arc<Mutex<Vec<usize>>>);

    impl Drop for Sink {
        fn drop(&mut self) {
            self.1.lock().unwrap().push(self.0.len());
        }
    }

    impl AsyncWrite for Sink {
        fn poll_write(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, piece: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            self.0.extend_from_slice(piece);
            std::task::Poll::Ready(Ok(piece.len()))
        }

        fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Fetches file 2 of message 7: its end, and how much each part had that was dropped before.
    async fn download(client: &Client) -> (Result<(FileInfo, Vec<u8>), Failure>, Vec<usize>) {
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let end = client.download(7, 2, async |_| Ok(Sink(Vec::new(), dropped.clone()))).await;
        let before = dropped.lock().unwrap().clone();
        (end.map(|(file, sink)| (file, sink.0.clone())), before)
    }

    #[tokio::test]
    async fn a_file_comes_through_the_relay_and_is_the_announced_one() {
        let data = crate::temp_values::random_bytes(300_000);
        let (server, client, held) = client_of({ let data = data.clone(); move |_, _| file(&of_message(&data), &data) }).await;
        let (end, dropped) = download(&client).await;
        let (info, got) = end.unwrap();
        assert!(got == data && dropped.is_empty());
        assert_eq!(serde_json::to_value(&info).unwrap(), of_message(&data));
        let asked = server.asked();
        assert_eq!((asked.len(), asked[0].line.as_str(), asked[0].header("authorization")), (1, "GET /v1/messages/7/files/2", Some(format!("Bearer {}", held.text()).as_str())));
    }

    /// The relay cannot say any more what went wrong: it ends the connection. What came is dropped before the next try.
    #[tokio::test]
    async fn a_file_that_breaks_off_is_fetched_again_and_what_came_is_dropped() {
        let data = crate::temp_values::random_bytes(300_000);
        for good_after in [Some(2), None] {
            let relay = { let data = data.clone(); move |at, _: &Asked| if good_after.is_some_and(|n| at >= n) { file(&of_message(&data), &data) } else { cut(&of_message(&data), &data[..200_000]) } };
            let (server, client, _) = client_of(relay).await;
            let (end, dropped) = download(&client).await;
            assert!(dropped.iter().all(|n| (1..=200_000).contains(n)), "{dropped:?}");
            match good_after {
                Some(n) => assert!(end.unwrap().1 == data && dropped.len() == n),
                None => {
                    let failure = end.unwrap_err();
                    assert!(failure.text.starts_with("file 2 of message 7 was not fetched: "), "{failure}");
                    assert_eq!((dropped.len(), server.asked().len()), (TRIES as usize, TRIES as usize));
                }
            }
        }
        // One that stands still is given up, and fetched again too.
        let relay = { let data = data.clone(); move |at, _: &Asked| if at == 0 { stuck(&of_message(&data), &data[..200_000]) } else { file(&of_message(&data), &data) } };
        let (_server, client, _) = with_times(Times { stall: Duration::from_secs(3), ..quick() }, relay).await;
        let (end, dropped) = download(&client).await;
        assert!(end.unwrap().1 == data && !dropped.is_empty());
        let (_server, client, _) = with_times(Times { answer: Duration::from_millis(500), ..quick() }, |_, _| Answer::Silent).await;
        assert!(download(&client).await.0.unwrap_err().text.ends_with("it is too late"));
    }

    #[tokio::test]
    async fn a_file_that_is_not_the_announced_one_is_refused() {
        let data = crate::temp_values::random_bytes(100_000);
        let mut other = data.clone();
        other[5] ^= 1;
        let (server, client, _) = client_of({ let data = data.clone(); move |_, _| file(&of_message(&data), &other) }).await;
        let (end, dropped) = download(&client).await;
        assert!(end.unwrap_err().text.ends_with("what came (100000 bytes) is not what was sent (100000 bytes)"));
        assert_eq!((dropped, server.asked().len()), (vec![100_000], 1), "another try gives the same");
        // What the head says has to be a file, this one, and as long as its bytes: before anything is made for it.
        let with = |name: &str, value: Value| {
            let mut info = of_message(&data);
            info[name] = value;
            file(&info, &data)
        };
        let head = |value: Option<&str>| Answer::Whole(200, relays().into_iter().chain(value.map(|v| ("ai-env-msg-file", v.to_string()))).collect(), data.clone());
        let too_large = json!({"index": 2, "name": "b.md", "size": FILE_BYTES_MAX + 1, "sha256": of_message(&data)["sha256"]});
        let answers = [with("index", json!(1)), with("size", json!(99_999)), with("size", json!(100_001)), with("sha256", json!("x")), with("name", json!("../b.md")), cut(&too_large, b""), cut(&of_message(b""), b""), head(None), head(Some("e30=")), json(200, &of_message(&data))];
        let count = answers.len();
        let answers = Mutex::new(answers.into_iter());
        let (server, client, _) = client_of(move |_, _| answers.lock().unwrap().next().unwrap()).await;
        for at in 0..count {
            let made = std::cell::Cell::new(false);
            let end = client.download(7, 2, async |_| { made.set(true); Ok(Vec::new()) }).await;
            assert_eq!((end.unwrap_err(), made.get(), server.asked().len()), (not_understood(), false, at + 1), "{at}");
        }
        // A refusal, and one of this side: neither changes by itself.
        let (server, client, _) = client_of(|_, _| refusal(Code::NoSuchMessage, "You have no such file.")).await;
        assert_eq!((download(&client).await, server.asked().len()), ((Err(Failure::of(Code::NoSuchMessage, "You have no such file.")), vec![]), 1));
        let (server, client, _) = client_of({ let data = data.clone(); move |_, _| file(&of_message(&data), &data) }).await;
        assert_eq!(client.download(7, 2, async |_| Err::<Vec<u8>, _>(Failure::here("no room"))).await.unwrap_err().text, "no room");
        assert_eq!(server.asked().len(), 1);
    }

    // ---- the tunnel -----------------------------------------------------------------------------

    #[test]
    fn only_the_port_of_the_tunnel_on_this_computer_needs_the_tunnel() {
        let through = |address: &str, port| Tunnel::to(&Relay { address: address.parse().unwrap(), port, relay_id: String::new(), authority: String::new() }).is_some();
        assert!(through("127.0.0.1", 28_443));
        for (address, port) in [("127.0.0.1", 8_443), ("127.0.0.1", 28_444), ("10.80.0.10", 28_443), ("10.80.0.10", 8_443), ("::1", 28_443)] {
            assert!(!through(address, port), "{address} {port}");
        }
    }

    #[tokio::test]
    async fn the_tunnel_is_asked_for_before_each_request_and_says_why_it_fails() {
        static ASKED: AtomicU64 = AtomicU64::new(0);
        fn ready() -> Result<(), way::NoWay> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        const WHY: &str = "The bastion does not answer from this network.";
        let (server, mut client, _) = client_of(|_, asked| if asked.line.starts_with("GET /v1/listen") { refusal(Code::Off, "off") } else { json(200, &delivery(7, false)) }).await;
        client.tunnel = Some(Tunnel { ready, reason: || Some(WHY.to_string()) });
        for n in 1..=2 {
            client.get(7).await.unwrap();
            assert_eq!(ASKED.load(Ordering::SeqCst), n);
        }
        let mut listener = client.listen();
        until(|| ASKED.load(Ordering::SeqCst) > 2).await;
        drop(listener);
        // Nobody listens there any more.
        drop(server);
        let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let mut relay = relay_at(&relay(|_, _| Answer::Silent).await);
        relay.port = gone.port();
        let mut client = Client::with(&relay, Held::new(), quick()).unwrap();
        assert!(client.get(7).await.unwrap_err().text.contains("Connection refused"));
        for (reason, says) in [((|| Some(WHY.to_string())) as fn() -> Option<String>, "no answer from the relay: The bastion does not answer from this network."), (|| None, "no answer from the relay: Connection refused")] {
            client.tunnel = Some(Tunnel { ready, reason });
            let failure = client.get(7).await.unwrap_err();
            assert!(failure.text.starts_with(says) && !failure.unsure, "{failure:?}");
        }
        client.tunnel = Some(Tunnel { ready, reason: || Some(WHY.to_string()) });
        listener = client.listen();
        until(|| listener.trouble().is_some()).await;
        assert_eq!(listener.trouble().unwrap().text, format!("the connection to the relay is gone: {WHY}"));
        // One that does not start is no connection either: asked for a while, and nothing went out. What lasts until somebody
        // changes something is said at once; a listener goes on asking all the same.
        static TRIED: AtomicU64 = AtomicU64::new(0);
        fn no(lasting: bool) -> Result<(), way::NoWay> {
            TRIED.fetch_add(1, Ordering::SeqCst);
            Err(way::NoWay { why: "port 28443 is taken by another program".to_string(), lasting })
        }
        for (ready, once) in [((|| no(false)) as fn() -> Result<(), way::NoWay>, false), (|| no(true), true)] {
            client.tunnel = Some(Tunnel { ready, reason: || None });
            TRIED.store(0, Ordering::SeqCst);
            let failure = client.get(7).await.unwrap_err();
            assert_eq!((failure.text.as_str(), failure.unsure), ("no way to the relay: port 28443 is taken by another program", false));
            assert_eq!(TRIED.load(Ordering::SeqCst) == 1, once);
            TRIED.store(0, Ordering::SeqCst);
            listener = client.listen();
            until(|| TRIED.load(Ordering::SeqCst) > 4 && listener.trouble().is_some()).await;
            assert!(listener.trouble().unwrap().text.ends_with("port 28443 is taken by another program"));
        }
        // Nor does a request wait for one that hangs.
        client.tunnel = Some(Tunnel { ready: || { std::thread::sleep(Duration::from_secs(2)); Ok(()) }, reason: || None });
        client.times.connect = Duration::from_millis(50);
        let failure = client.get(7).await.unwrap_err();
        assert_eq!((failure.text.as_str(), failure.unsure), ("no way to the relay: the tunnel to the relay does not start in time", false));
    }

    /// While the relay is busy there is a connection: one that is refused after that is tried again as long as any other.
    #[tokio::test]
    async fn waiting_for_a_place_takes_nothing_from_the_time_for_a_connection() {
        static ASKED: AtomicU64 = AtomicU64::new(0);
        fn ready() -> Result<(), way::NoWay> {
            if ASKED.fetch_add(1, Ordering::SeqCst) == 1 { Err("the tunnel starts".to_string().into()) } else { Ok(()) }
        }
        let info = of_message(b"abc");
        let times = Times { knock: Duration::from_secs(3), busy: Duration::from_secs(5), ..quick() };
        let (server, mut client, _) = with_times(times, move |at, _| if at == 0 { refusal(Code::Busy, "All places for files are taken.") } else { file(&info, b"abc") }).await;
        client.tunnel = Some(Tunnel { ready, reason: || None });
        assert_eq!(client.download(7, 2, async |_| Ok(Vec::new())).await.unwrap().1, b"abc");
        assert_eq!((ASKED.load(Ordering::SeqCst), server.asked().len()), (3, 2));
    }

    // ---- measuring ------------------------------------------------------------------------------

    #[tokio::test]
    async fn a_file_is_measured_and_a_text_with_a_secret_is_not_sent() {
        async fn of(bytes: &[u8]) -> Result<FileToUpload, Failure> {
            measure("a.txt", &mut std::io::Cursor::new(bytes.to_vec())).await
        }
        for n in [0, 3, PIECE - 1, PIECE, PIECE + 1, 3 * PIECE] {
            let data = crate::temp_values::random_bytes(n);
            assert_eq!(of(&data).await.unwrap(), FileToUpload { name: "a.txt".to_string(), size: n as u64, sha256: hex::encode(Sha256::digest(&data)) }, "{n}");
        }
        let secret = format!("{} {}", "password:", random_alnum(24));
        let filler = |n: usize| "lorem ipsum \u{e9}\n".repeat(n / 14);
        for text in [format!("{secret}\n"), format!("{}{secret}\n", filler(PIECE - 20)), format!("{}{secret}", filler(200_000))] {
            let failure = of(text.as_bytes()).await.unwrap_err();
            assert_eq!(failure.code, Some(Code::SecretFound));
            assert!(!failure.text.contains(&secret[10..]), "{failure}");
        }
        // A messenger token's beginning alone, across two pieces.
        let claims = ai_env_messenger::token::Claims { iss: "mac".to_string(), sub: "lead".to_string(), aud: "ai-env-relay/messenger".to_string(), iat: 1, exp: 604_801, ttl: 604_800, jti: uuid::Uuid::now_v7().to_string(), per_hour: 1, to: vec!["vm-1".to_string()] };
        let kid = ai_env_worker::mldsa::MlDsa65Key::generate().unwrap().public_key().kid();
        let input = ai_env_messenger::token::signing_input(&kid, &claims).unwrap();
        let text = format!("{}{}", "word ".repeat((PIECE - 30) / 5), &input[..90]);
        assert_eq!(of(text.as_bytes()).await.unwrap_err().code, Some(Code::SecretFound));
        // What is no text is not read.
        assert!(of(&[&[0u8][..], secret.as_bytes()].concat()).await.is_ok());
        assert_eq!(of(&[&[0xe9, b' '][..], secret.as_bytes()].concat()).await.unwrap_err().code, Some(Code::SecretFound), "an old 8-bit alphabet is text");
    }

    #[tokio::test]
    async fn a_file_larger_than_the_limit_is_not_measured_to_its_end() {
        let mut endless = tokio::io::repeat(0);
        let failure = measure("a.bin", &mut endless).await.unwrap_err();
        assert_eq!(failure.code, Some(Code::TooLarge));
    }

    // ---- listening ------------------------------------------------------------------------------

    /// A relay whose nth listener gets what `script` says; nothing after the script's end.
    async fn listened(times: Times, script: Vec<Answer>) -> (Server, Client, Arc<Held>) {
        let script = Mutex::new(script.into_iter());
        with_times(times, move |_, asked| {
            assert_eq!(asked.line, "GET /v1/listen");
            script.lock().unwrap().next().unwrap_or(Answer::Silent)
        })
        .await
    }

    /// Lines that are sent at once, on a connection that stays when `stay`, and ends otherwise.
    fn lines(events: &[Value], stay: bool) -> Answer {
        let (tell, lines) = mpsc::unbounded_channel();
        for event in events {
            tell.send(format!("{event}\n")).unwrap();
        }
        if stay {
            std::mem::forget(tell);
        }
        Answer::Lines(lines)
    }

    fn hello() -> Value {
        json!({"ev": "hello", "name": "vm-1", "to": ["lead"], "now": 1, "exp": 2})
    }

    fn message(number: u64, again: bool) -> Value {
        let mut event = delivery(number, again);
        event["ev"] = json!("message");
        event
    }

    /// The next event, in a word.
    async fn word(listener: &mut Listener) -> String {
        match timeout(Duration::from_secs(20), listener.next()).await.expect("an event") {
            Ok(Event::Hello { .. }) => "hello".to_string(),
            Ok(Event::Message(m)) => format!("message {}{}", m.number, if m.again { " again" } else { "" }),
            Ok(Event::Withdrawn { number }) => format!("withdrawn {number}"),
            Ok(Event::Paused { from, to, .. }) => format!("paused {from} {to}"),
            Ok(Event::Bye { code }) => format!("bye {code:?}"),
            Ok(other) => format!("{other:?}"),
            Err(failure) => format!("failure {:?}", failure.code),
        }
    }

    async fn words(listener: &mut Listener, n: usize) -> Vec<String> {
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(word(listener).await);
        }
        out
    }

    #[tokio::test]
    async fn a_listener_gives_each_event_and_leaves_out_what_is_no_news() {
        let tick = json!({"ev": "tick"});
        let events = [hello(), tick.clone(), message(3, true), json!({"ev": "weather", "sky": 1}), json!({"ev": "message", "number": "x"}), json!({"ev": "withdrawn", "number": 3}), json!({"ev": "paused", "from": "a", "to": "vm-1", "until": 5}), tick, message(4, false)];
        let (server, client, held) = listened(quick(), vec![lines(&events, true)]).await;
        let mut listener = client.listen();
        assert_eq!(words(&mut listener, 5).await, ["hello", "message 3 again", "withdrawn 3", "paused a vm-1", "message 4"]);
        assert!(listener.trouble().is_none());
        let asked = server.asked();
        assert_eq!((asked[0].header("ai-env-msg"), asked[0].header("authorization")), (Some("1"), Some(format!("Bearer {}", held.text()).as_str())));
        drop(listener);
        while server.ended() == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_lost_connection_comes_back_and_a_message_is_given_once() {
        let damaged = {
            let (tell, lines) = mpsc::unbounded_channel();
            tell.send(format!("{}\n{{\"ev\":\"mess\u{1}\n", hello())).unwrap();
            std::mem::forget(tell);
            Answer::Lines(lines)
        };
        let long = {
            let (tell, lines) = mpsc::unbounded_channel();
            tell.send("x".repeat(ANSWER_MAX + 2)).unwrap();
            std::mem::forget(tell);
            Answer::Lines(lines)
        };
        let (server, client, _) = listened(
            quick(),
            vec![
                lines(&[hello(), message(3, false)], false),
                Answer::Raw(Vec::new()),
                refusal(Code::Busy, "too many"),
                damaged,
                long,
                lines(&[hello(), message(3, true), message(4, false)], true),
            ],
        )
        .await;
        let mut listener = client.listen();
        assert_eq!(words(&mut listener, 5).await, ["hello", "message 3", "hello", "hello", "message 4"]);
        assert_eq!(server.asked().len(), 6);
        // A new listener does not know what the last one gave.
        let (_server, client, _) = listened(quick(), vec![lines(&[hello(), message(3, true)], true)]).await;
        assert_eq!(words(&mut client.listen(), 2).await, ["hello", "message 3 again"]);
    }

    /// What a revoked name sent is taken back, and comes again after its release, on the same connection or on a later one.
    #[tokio::test]
    async fn a_message_that_was_taken_back_is_given_when_it_comes_again() {
        let taken_back = || vec![hello(), message(5, false), json!({"ev": "withdrawn", "number": 5})];
        let same = [taken_back(), vec![message(5, false), message(6, false)]].concat();
        let (_server, client, _) = listened(quick(), vec![lines(&same, true)]).await;
        assert_eq!(words(&mut client.listen(), 5).await, ["hello", "message 5", "withdrawn 5", "message 5", "message 6"]);
        let (_server, client, _) = listened(quick(), vec![lines(&taken_back(), false), lines(&[hello(), message(5, false), message(6, false)], true)]).await;
        assert_eq!(words(&mut client.listen(), 6).await, ["hello", "message 5", "withdrawn 5", "hello", "message 5", "message 6"]);
    }

    /// Many programs lose a relay that ended at the same moment. A connection that stood for a while begins the pauses anew.
    #[tokio::test]
    async fn a_listener_waits_longer_after_each_loss_and_begins_anew_after_a_good_connection() {
        let (first, longest) = (Duration::from_millis(100), Duration::from_millis(1_600));
        let begun: Arc<Mutex<Vec<Instant>>> = Arc::default();
        let (told, good) = mpsc::unbounded_channel();
        told.send(format!("{}\n", hello())).unwrap();
        let good = Mutex::new(Some(good));
        let server = relay({
            let begun = begun.clone();
            move |at, _| {
                begun.lock().unwrap().push(Instant::now());
                match at {
                    // One says hello and is gone, which is a loss like the others.
                    0 | 2 => lines(&[hello()], false),
                    4 => Answer::Lines(good.lock().unwrap().take().unwrap()),
                    5 => Answer::Silent,
                    _ => refusal(Code::Busy, "too many"),
                }
            }
        })
        .await;
        let client = Client::with(&relay_at(&server), Held::new(), Times { pause: first, pause_max: longest, ..quick() }).unwrap();
        let mut listener = client.listen();
        assert_eq!(words(&mut listener, 3).await, ["hello", "hello", "hello"]);
        let waited = { let begun = begun.lock().unwrap(); begun[4] - begun[0] };
        assert!(waited >= first.mul_f64(0.75 * f64::from(1 + 2 + 4 + 8)), "four losses, and only {waited:?} of pauses");
        sleep(longest + first).await;
        drop(told);
        let lost = Instant::now();
        while begun.lock().unwrap().len() < 6 {
            sleep(Duration::from_millis(5)).await;
        }
        assert!(lost.elapsed() < longest.mul_f64(0.75), "a good connection was lost, and the next one came after {:?}", lost.elapsed());
    }

    #[tokio::test]
    async fn a_connection_without_a_sign_of_life_is_dead() {
        let (server, client, _) = listened(Times { silence: Duration::from_millis(700), ..quick() }, vec![lines(&[hello()], true), lines(&[hello(), message(1, false)], true)]).await;
        let mut listener = client.listen();
        assert_eq!(word(&mut listener).await, "hello");
        assert!(listener.trouble().is_none());
        assert_eq!(words(&mut listener, 2).await, ["hello", "message 1"]);
        assert!(server.asked().len() >= 2);
        // Ticks alone keep one alive.
        let (tell, ticks) = mpsc::unbounded_channel();
        let (server, client, _) = listened(Times { silence: Duration::from_millis(1_500), ..quick() }, vec![Answer::Lines(ticks)]).await;
        let mut listener = client.listen();
        for _ in 0..30 {
            tell.send("{\"ev\":\"tick\"}\n".to_string()).unwrap();
            sleep(Duration::from_millis(100)).await;
        }
        tell.send(format!("{}\n", message(9, false))).unwrap();
        assert_eq!((word(&mut listener).await.as_str(), server.asked().len()), ("message 9", 1));
    }

    #[tokio::test]
    async fn after_a_refused_token_only_another_one_brings_it_back() {
        let bye = |code: &str| lines(&[hello(), json!({"ev": "bye", "code": code})], false);
        for (first, words_before, code) in [
            (bye("token_ended"), 1, Code::TokenEnded),
            (refusal(Code::TokenReplaced, "a newer one"), 0, Code::TokenReplaced),
            (refusal(Code::TokenRefused, "no"), 0, Code::TokenRefused),
        ] {
            let (server, client, held) = listened(quick(), vec![first, lines(&[hello(), message(1, false)], true)]).await;
            let mut listener = client.listen();
            words(&mut listener, words_before).await;
            let failure = timeout(Duration::from_secs(20), listener.next()).await.unwrap().unwrap_err();
            assert_eq!(failure.code, Some(code), "{failure}");
            assert_eq!(listener.trouble(), Some(failure));
            assert!(timeout(Duration::from_millis(300), listener.next()).await.is_err(), "{code:?}: nothing more until there is another token");
            assert_eq!(server.asked().len(), 1, "{code:?}");
            held.renew();
            assert_eq!(words(&mut listener, 2).await, ["hello", "message 1"], "{code:?}");
        }
    }

    /// Two programs of one name, at a relay that keeps one listener for each name. The one that had to give way does not come
    /// back when the owner renews the token, which would end the one that works.
    #[tokio::test]
    async fn the_program_that_had_to_give_way_stays_away() {
        let seat: Arc<Mutex<Option<mpsc::UnboundedSender<String>>>> = Arc::default();
        let bye = |code: &str| format!("{}\n", json!({"ev": "bye", "code": code}));
        let (server, client, held) = client_of({
            let seat = seat.clone();
            move |_, _| {
                let (tell, lines) = mpsc::unbounded_channel();
                tell.send(format!("{}\n", hello())).unwrap();
                if let Some(before) = seat.lock().unwrap().replace(tell) {
                    let _ = before.send(bye("elsewhere"));
                }
                Answer::Lines(lines)
            }
        })
        .await;
        let mut first = client.listen();
        assert_eq!(word(&mut first).await, "hello");
        let mut second = client.listen();
        assert_eq!(word(&mut second).await, "hello");
        let failure = timeout(Duration::from_secs(20), first.next()).await.unwrap().unwrap_err();
        assert_eq!((failure.code, first.trouble()), (Some(Code::Elsewhere), Some(failure.clone())));
        // The owner renews the token, and the relay ends the listener of the older one.
        held.renew();
        let working = seat.lock().unwrap().take().unwrap();
        working.send(bye("token_replaced")).unwrap();
        assert_eq!(word(&mut second).await, "hello", "the one that works goes on with the new token");
        assert!(timeout(Duration::from_millis(500), second.next()).await.is_err(), "and nobody takes the name from it");
        assert_eq!(server.asked().len(), 3);
        // Whoever asks the first one again hears the same again, and only a new listener takes the name back.
        for _ in 0..2 {
            assert_eq!(timeout(Duration::from_secs(20), first.next()).await.expect("an answer").unwrap_err(), failure);
        }
        assert_eq!(word(&mut client.listen()).await, "hello");
        assert_eq!(word(&mut second).await, "failure Some(Elsewhere)");
    }

    #[tokio::test]
    async fn a_missing_token_is_told_once_and_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm-1.jwt");
        let (server, client, _) = listened(quick(), vec![lines(&[hello()], true)]).await;
        let mut listener = client.holder(Arc::new(TokenFile(path.clone()))).listen();
        let failure = timeout(Duration::from_secs(20), listener.next()).await.unwrap().unwrap_err();
        assert!(failure.code.is_none() && failure.text.contains("there is no token here"), "{failure}");
        assert!(timeout(Duration::from_millis(100), listener.next()).await.is_err() && server.asked().is_empty());
        std::fs::write(&path, random_alnum(50)).unwrap();
        assert_eq!(word(&mut listener).await, "hello");
    }

    #[tokio::test]
    async fn the_switch_is_waited_for_and_what_does_not_pass_is_told_once() {
        let off = || refusal(Code::Off, "switched off");
        let old = || refusal(Code::BadRequest, "update ai-env");
        let (server, client, _) = listened(quick(), vec![lines(&[hello(), json!({"ev": "bye", "code": "off"})], false), off(), off(), old(), old(), lines(&[hello()], true)]).await;
        let mut listener = client.listen();
        assert_eq!(words(&mut listener, 4).await, ["hello", "bye Off", "failure Some(BadRequest)", "hello"]);
        assert_eq!(server.asked().len(), 6);
        assert!(listener.trouble().is_none());
        // While there is no connection, the reason can be asked for.
        let (_server, client, _) = listened(Times { pause: Duration::from_secs(20), pause_max: Duration::from_secs(20), ..quick() }, vec![off()]).await;
        let listener = client.listen();
        while listener.trouble().is_none() {
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(listener.trouble().unwrap().code, Some(Code::Off));
        // What answers there without the messenger's version is no messenger.
        let line = format!("{}\n", hello()).into_bytes();
        let (_server, client, _) = listened(quick(), vec![Answer::Whole(200, Vec::new(), line), lines(&[hello(), message(1, false)], true)]).await;
        assert_eq!(words(&mut client.listen(), 2).await, ["hello", "message 1"]);
    }

    #[tokio::test]
    async fn a_call_that_was_given_up_loses_nothing() {
        let events: Vec<Value> = std::iter::once(hello()).chain((1..=40).map(|n| message(n, false))).collect();
        let (_server, client, _) = listened(quick(), vec![lines(&events, true)]).await;
        let mut listener = client.listen();
        let mut got = Vec::new();
        while got.len() < 41 {
            // Given up at every place there is.
            if let Ok(event) = timeout(Duration::from_micros(got.len() as u64 * 20), listener.next()).await {
                got.push(event.unwrap());
            }
        }
        let numbers: Vec<u64> = got.iter().filter_map(|e| if let Event::Message(m) = e { Some(m.number) } else { None }).collect();
        assert_eq!(numbers, (1..=40).collect::<Vec<_>>());
    }
}
