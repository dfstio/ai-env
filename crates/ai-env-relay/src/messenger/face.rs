//! The messenger's port. Two sides can reach it, the bastion with everybody behind it and the MicroVMs, and on both this is
//! what somebody without a token can reach. It takes a connection within the limits, TLS 1.3 with the relay's certificate,
//! one request's head, and the token; everything else waits for a token that verified.
//!
//! The order, for each connection: [`Door`] (the side, its counts, its bucket), the handshake, then for each request
//! [`Face::request`]: the head; method, path and version; is the messenger open; the token, with one signature check; the
//! name; the body's length, a place for it in memory, the body; the work.
//!
//! - A refusal that comes before the work is the connection's last answer, and so is every 401. Who has no token has a place
//!   for the handshake, one head and one answer. And an agent that asks too often has one signature check for each new
//!   connection, of which its side has a bucket: a check costs far more than the refusal.
//! - All callers of a side have one address, so nothing is counted by it and nobody is shut out for what another one did.
//!   Each side has places of its own: whatever comes from one, the other has all of its own.
//! - A name has a few connections, and what its bodies and answers hold in memory is counted together: one agent leaves
//!   room for the others, whatever it does.
//! - A file is no such body: it passes in pieces ([`Arriving`], [`Leaving`]), and has its limits in
//!   [`transfer`](super::service::transfer).
//! - `POST /v1/call` is none of the messenger's requests: [`Face::call`] has its own token and its own room, and the relay
//!   itself ([`House::look`]) does the work.
//! - hyper reads the head and frames the bodies. What is no HTTP/1 request at all (a bad line or header, two different
//!   lengths, a head that is too long) it refuses by itself, with 400, 414 or 431, `Date` and no body, and closes: only
//!   these answers have no version header.
//! - hyper reads one buffer ahead, so up to 16 KiB of a body can be here before its token was looked at. Nobody sees them,
//!   and no more follows until the body has its place.
//! - A caller that closes its side, half or whole, is gone: whatever is done for it is dropped on the spot.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::{Duration, SystemTime};

use ai_env_messenger::limits::{BODY_MAX, CALL_ANSWER_MAX, CALL_BODY_MAX, CALL_NAME, TRANSFER_BYTES_MAX, VERSION, VERSION_HEADER};
use ai_env_messenger::token::{self, Verified};
use ai_env_messenger::wire::{Code, ErrorBody, ErrorInfo, SourceCall};
use ai_env_worker::agent_jwt::{self, AgentFault, Trust, VerifiedAgent};
use bytes::{Buf, Bytes};
use http::header::{AsHeaderName, AUTHORIZATION, CONNECTION, CONTENT_TYPE};
use http::{request, HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{sleep_until, Instant, Sleep};
use tokio_util::sync::CancellationToken;

use super::hub::{LISTENERS_INSIDE, LISTENERS_MAX};
use super::room::{Held, Place, Room};
use crate::config::ms;
use crate::limits::TokenBucket;
use crate::lists::{AgentKey, AgentRevoked};
use crate::net::{Caller as From, Callers};

/// Connections at the same time: the bastion's and the MicroVMs'.
pub const CONNS: u32 = CONNS_BASTION + CONNS_INSIDE;
/// The bastion's: a listener for each name, all transfers, and 8 for calls.
const CONNS_BASTION: u32 = 52;
const CONNS_INSIDE: u32 = 12;
/// What the face holds at most outside the rooms: for each connection the buffers for its requests, for TLS in both
/// directions and its own state.
pub const MEMORY_MAX: usize = CONNS as usize * 73_728;
/// The kernel's buffers of a connection, in each direction. By itself Linux lets them grow to megabytes, all of it counts
/// against the unit's `MemoryMax`, and what is in them has given back its place in the room. It is enough for a body of the
/// largest kind within some seconds over a slow line.
const SOCKET_BUFFER: usize = 16_384;
/// The path of [`Face::call`].
const CALL: &str = "/v1/call";
/// A call's place: its body, and its answer twice, since the answer grows while it arrives.
const CALL_PLACE: usize = CALL_BODY_MAX + 2 * CALL_ANSWER_MAX;
/// The memory for calls: four at once.
pub const CALLS_ROOM: usize = 4 * CALL_PLACE;
/// What the kernel holds at most for the connections: Linux takes twice the number that it is given.
pub const SOCKETS_MAX: usize = CONNS as usize * 2 * 2 * SOCKET_BUFFER;
/// What rustls keeps of an answer for a reader that is slow. The rest stays in its place in the room.
const TLS_BUFFER: usize = 16_384;
/// After a refusal that left a body unread, what still comes of it is thrown away for this long. A socket that is closed
/// at once would answer it with a reset, and the caller could lose the refusal.
const LINGER: Duration = Duration::from_secs(1);
/// After a stop, what runs has this long to end.
const DRAIN: Duration = Duration::from_secs(5);
/// hyper takes no smaller buffer than this.
const HYPER_BUFFER_MIN: usize = 8_192;

/// The messenger's port, open.
pub struct Port(TcpListener);

impl Port {
    /// The port at `addr`: at `[::]` for the callers of both families, see [`crate::net::open`].
    pub async fn open(addr: SocketAddr) -> io::Result<Port> {
        crate::net::open(addr, |addr| std::future::ready(Port::bind(addr))).await
    }

    /// Each connection has the buffers of the socket that listens.
    fn bind(addr: SocketAddr) -> io::Result<Port> {
        let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        socket.set_reuseaddr(true)?;
        socket.set_send_buffer_size(SOCKET_BUFFER as u32)?;
        socket.set_recv_buffer_size(SOCKET_BUFFER as u32)?;
        socket.bind(addr)?;
        socket.listen(1_024).map(Port)
    }
}

/// A data source's answer to [`House::look`], when it is there.
pub type Look<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, Refused>> + Send + 'a>>;

/// What the face needs of the relay that it is a part of.
pub trait House: Send + Sync + 'static {
    /// The messenger's TLS settings, from the live `tls.pem`.
    fn tls(&self) -> Option<Arc<rustls::ServerConfig>>;
    /// The key ring and the revoked tokens, while both files are loaded and fresh.
    fn keys(&self) -> Option<(Arc<AgentKey>, Arc<AgentRevoked>)>;
    /// The relay's id, which a token's `aud` names.
    fn relay_id(&self) -> &str;
    /// The clock.
    fn now(&self) -> SystemTime;
    /// One call of a data source for the holder of `token`, which is `agent`'s: an op that only reads, and its whole answer.
    fn look(&self, agent: VerifiedAgent, token: String, asked: SourceCall) -> Look<'_>;
}

/// A request that the face let through, by its method and path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `POST /v1/present`
    Present,
    /// `POST /v1/files`
    Files,
    /// `PUT /v1/files/U`
    Upload(uuid::Uuid),
    /// `POST /v1/messages`
    Send,
    /// `GET /v1/listen`
    Listen,
    /// `GET /v1/messages?state=waiting[&after=N]`
    Waiting {
        /// Only what has a higher number; 0 for all.
        after: u64,
    },
    /// `GET /v1/messages/N`
    Message(u64),
    /// `GET /v1/messages/N/status`
    Status(u64),
    /// `POST /v1/messages/N/state`
    Report(u64),
    /// `GET /v1/messages/N/files/K`
    Download(u64, u32),
}

/// Bytes on their way in, in pieces: a message's file, or whatever else a route takes.
pub struct Arriving {
    /// How many they are, as `content-length` says.
    pub size: u64,
    body: UnsyncBoxBody<Bytes, ()>,
}

impl Arriving {
    /// `size` bytes in `body`.
    pub fn new(size: u64, body: impl Body<Data = Bytes> + Send + 'static) -> Arriving {
        Arriving { size, body: body.map_err(|_| ()).boxed_unsync() }
    }

    /// The next ones. None after the last, and when the caller has gone.
    pub async fn next(&mut self) -> Option<Bytes> {
        // Trailers come after chunks alone, and those were refused.
        self.body.frame().await?.ok()?.into_data().ok()
    }
}

/// Bytes on their way out, in pieces.
pub struct Leaving {
    /// How many they are.
    pub size: u64,
    /// The headers that say what they are.
    pub headers: Vec<(&'static str, String)>,
    /// All of its bytes, in order. When it ends before the last one, the caller's connection does too.
    pub next: mpsc::Receiver<Bytes>,
    /// Counts what has left.
    pub moved: Arc<Moved>,
    /// Dropped with the last piece: nothing of them is in the connection any more.
    pub there: mpsc::Sender<Infallible>,
}

/// How much has left, and when something of it moved last.
pub struct Moved {
    bytes: AtomicU64,
    last: Mutex<Instant>,
}

impl Moved {
    /// Nothing yet.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Moved {
        Moved { bytes: AtomicU64::new(0), last: Mutex::new(Instant::now()) }
    }

    /// The bytes that have left.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::SeqCst)
    }

    /// Something moved.
    pub fn touch(&self) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// So many bytes more have left.
    pub(super) fn left(&self, bytes: usize) {
        self.bytes.fetch_add(bytes as u64, Ordering::SeqCst);
        self.touch();
    }

    /// Waits until nothing has moved for `long`.
    pub async fn still(&self, long: Duration) {
        loop {
            let at = *self.last.lock().unwrap_or_else(PoisonError::into_inner) + long;
            if at <= Instant::now() {
                return;
            }
            sleep_until(at).await;
        }
    }
}

/// A refusal on its way to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The reason.
    pub code: Code,
    /// For a person ([`ai_env_messenger::wire::ErrorInfo::text`]'s rule).
    pub text: String,
    /// The name of the caller's list that it is about.
    pub name: Option<String>,
    /// When to try again, unix seconds.
    pub until: Option<u64>,
}

/// What stands behind the face. The service is one; the face's own tests have another.
pub trait Work: Send + Sync + 'static {
    /// Who asks, once [`Work::admit`] said yes.
    type Caller: Send + Sync + 'static;
    /// The lines of one listener.
    type Lines: Lines;

    /// Whether the messenger takes anything at all now, asked before the token is looked at.
    fn open(&self) -> Result<(), Refused>;

    /// After the signature and the claims: is the name blocked, is there a newer token, is it asking too often?
    fn admit(&self, token: Verified, route: Route) -> impl Future<Output = Result<Self::Caller, Refused>> + Send;

    /// Where the bodies of this caller have their places: its name's part of the room for requests.
    fn room<'a>(&'a self, caller: &'a Self::Caller) -> &'a Room;

    /// The JSON answer to every route but [`Route::Listen`] and those of a file's bytes. `body` is whole, and empty for a `GET`; its place is three
    /// times its size, which is enough for all that is made of it. The answer goes out with its own place.
    fn answer(&self, caller: &Self::Caller, route: Route, body: Held) -> impl Future<Output = Result<Held, Refused>> + Send;

    /// Takes the bytes of an upload that the caller announced, and answers in JSON.
    fn upload(&self, caller: &Self::Caller, upload: uuid::Uuid, body: Arriving) -> impl Future<Output = Result<Held, Refused>> + Send;

    /// File `k` of message `n`. `cut` ends the caller's connection: only so can it be ended while its socket takes nothing.
    fn download(&self, caller: &Self::Caller, n: u64, k: u32, cut: CancellationToken) -> impl Future<Output = Result<Leaving, Refused>> + Send;

    /// A listener for the caller's name, which ends the one before it.
    fn listen(&self, caller: &Self::Caller) -> impl Future<Output = Result<Self::Lines, Refused>> + Send;

    /// For the record: a request that the face refused. `name` is there when a good signature named it.
    fn refused(&self, name: Option<&str>, from: From, code: Code);

    /// For the status: a limit of the door ended a connection of this side that had shown no good token yet.
    fn crowded(&self, from: From);
}

/// The lines of a listening connection, each with its `\n`.
pub trait Lines: Send + 'static {
    /// The next one. It is asked for only when the last one has left, so a slow reader holds one text and no more. None
    /// ends the connection.
    fn next(&mut self) -> impl Future<Output = Option<Held>> + Send;
}

/// The places of one side.
#[derive(Debug, Clone)]
pub struct SideLimits {
    /// Connections.
    pub conns: u32,
    /// Of these, the listeners' at most. The rest is for requests: else listeners could take all places, and none of them
    /// could answer or report.
    pub listeners: u32,
    /// Those that showed no good token yet. When all these places are taken, a new connection gets the oldest one's.
    pub unproven: u32,
    /// New connections at once. Each costs a handshake.
    pub accepts_burst: u32,
    /// And a minute. It also gives a place without a token its time: at 20 a second 12 places leave each at least 0.6 s, and
    /// an agent needs a part of that to show its token.
    pub accepts_per_min: u32,
}

/// The face's limits.
#[derive(Debug, Clone)]
pub struct FaceLimits {
    /// Of the bastion, and of everybody behind it.
    pub bastion: SideLimits,
    /// Of all MicroVMs together.
    pub inside: SideLimits,
    /// Connections of one name on one side: a listener and some requests beside it.
    pub conns_per_name: u32,
    /// The TLS handshake, milliseconds.
    pub handshake_ms: u32,
    /// A request's head, bytes.
    pub head_max: usize,
    /// The head has this long, from the handshake or the answer before.
    pub head_ms: u32,
    /// The body has this long, if it is not a file's.
    pub body_ms: u32,
    /// A body waits this long for a place in memory.
    pub place_ms: u32,
    /// A listener that takes nothing for this long is cut.
    pub stuck_ms: u32,
}

impl Default for FaceLimits {
    fn default() -> FaceLimits {
        FaceLimits {
            bastion: SideLimits { conns: CONNS_BASTION, listeners: LISTENERS_MAX as u32, unproven: 12, accepts_burst: 200, accepts_per_min: 1_200 },
            inside: SideLimits { conns: CONNS_INSIDE, listeners: LISTENERS_INSIDE as u32, unproven: 4, accepts_burst: 60, accepts_per_min: 300 },
            conns_per_name: 4,
            handshake_ms: 3_000,
            head_max: 16_384,
            head_ms: 5_000,
            body_ms: 20_000,
            place_ms: 5_000,
            stuck_ms: 60_000,
        }
    }
}

impl FaceLimits {
    fn of(&self, from: From) -> &SideLimits {
        match from {
            From::Bastion => &self.bastion,
            From::Inside => &self.inside,
        }
    }
}

/// The face.
pub struct Face<W: Work> {
    house: Arc<dyn House>,
    work: Arc<W>,
    limits: FaceLimits,
    door: Arc<Door>,
    /// Connections that listen now.
    listening: Arc<AtomicU32>,
    /// Where the calls of data sources have their places.
    calls: Room,
}

impl<W: Work> Face<W> {
    /// It serves nothing yet. `callers` says who may knock.
    pub fn new(house: Arc<dyn House>, work: Arc<W>, callers: Callers, limits: FaceLimits) -> Arc<Face<W>> {
        let door = Door::new(callers, limits.clone());
        Arc::new(Face { house, work, limits, door, listening: Arc::default(), calls: Room::new(CALLS_ROOM) })
    }

    /// Takes connections until `stop`; then no new request, and what runs has a moment to end.
    pub async fn serve(self: Arc<Self>, port: Port, stop: CancellationToken) {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                accepted = port.0.accept() => match accepted {
                    // Whoever finds no place is closed before a byte of it was read.
                    Ok((tcp, peer)) => if let Some(slot) = self.admit(peer.ip()) {
                        let _ = tcp.set_nodelay(true);
                        conns.spawn(Arc::clone(&self).connection(tcp, slot, stop.clone()));
                    }
                    Err(e) => {
                        // Out of descriptors and the like: wait a moment rather than spin.
                        tracing::warn!("messenger: accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                Some(_) = conns.join_next() => {}
                () = stop.cancelled() => break,
            }
        }
        drop(port);
        let _ = tokio::time::timeout(DRAIN, async { while conns.join_next().await.is_some() {} }).await;
        // What is left is cut here, with the set.
    }

    /// A place at the door for a new connection, and what the others hear of it.
    fn admit(&self, ip: IpAddr) -> Option<Slot> {
        // A stranger, whom the server's own rules should have stopped already.
        let from = self.door.callers.of(ip)?;
        let entered = self.door.enter(from, Instant::now());
        if entered.as_ref().is_none_or(|slot| slot.pushed) {
            self.work.crowded(from);
        }
        if entered.is_none() {
            self.work.refused(None, from, Code::Busy);
        }
        entered
    }

    /// Connections now: all, and those that listen.
    pub fn counts(&self) -> (u32, u32) {
        (u32::try_from(self.door.inside().conns.len()).unwrap_or(u32::MAX), self.listening.load(Ordering::SeqCst))
    }

    /// One connection, from its first byte to its end, or until it gives its place to another one.
    async fn connection<IO>(self: Arc<Self>, io: IO, slot: Slot, stop: CancellationToken)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let cut = slot.cut.clone();
        cut.run_until_cancelled(self.uncut(io, slot, stop)).await;
    }

    async fn uncut<IO>(self: Arc<Self>, io: IO, slot: Slot, stop: CancellationToken)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(tls) = self.house.tls() else { return };
        let unread = Arc::new(AtomicBool::new(false));
        let pipe = Pipe { io, stuck: ms(self.limits.stuck_ms), stall: None, unread: Arc::clone(&unread), linger: None };
        let handshake = tokio::time::timeout(ms(self.limits.handshake_ms), tokio_rustls::TlsAcceptor::from(tls).accept(pipe));
        let mut stream = tokio::select! {
            done = handshake => match done {
                Ok(Ok(stream)) => stream,
                _ => return,
            },
            () = stop.cancelled() => return,
        };
        stream.get_mut().1.set_buffer_limit(Some(TLS_BUFFER));
        let conn = Arc::new(Conn { slot, unread });
        let requests = service_fn(|asked| {
            let (face, conn, stop) = (Arc::clone(&self), Arc::clone(&conn), stop.clone());
            async move { Ok::<_, Infallible>(face.request(&conn, &stop, asked).await) }
        });
        let mut http = http1::Builder::new();
        http.timer(TokioTimer::new()).header_read_timeout(ms(self.limits.head_ms));
        http.max_header_size(self.limits.head_max).max_buf_size(self.limits.head_max.max(HYPER_BUFFER_MIN));
        // Queued, never copied: a text is in memory once, and its place is free when its last byte has left.
        http.writev(true);
        let served = http.serve_connection(TokioIo::new(stream), requests);
        tokio::pin!(served);
        tokio::select! {
            _ = served.as_mut() => return,
            () = stop.cancelled() => served.as_mut().graceful_shutdown(),
        }
        let _ = served.await;
    }

    /// One request.
    async fn request(&self, conn: &Conn, stop: &CancellationToken, asked: Request<Incoming>) -> Response<Out> {
        let (head, body) = asked.into_parts();
        let announced = !body.is_end_stream();
        if head.uri.path() == CALL {
            return self.call(conn, stop, &head, body).await.unwrap_or_else(|no| {
                conn.unread.fetch_or(announced, Ordering::SeqCst);
                last(refusal(no))
            });
        }
        let ready = async {
            let (route, caller, name) = self.enter(conn, stop, &head).await?;
            let body = match route {
                Route::Upload(upload) => Asked::File(upload, self.file(conn, &name, body)?),
                _ => Asked::Whole(self.body(conn, route, &caller, &name, body).await?),
            };
            Ok((route, caller, body))
        };
        let (route, caller, body) = match ready.await {
            Ok(ready) => ready,
            Err(no) => {
                conn.unread.fetch_or(announced, Ordering::SeqCst);
                return last(refusal(no));
            }
        };
        let done = match (route, body) {
            (Route::Listen, _) => self.work.listen(&caller).await.map(|lines| last(self.lines(lines))),
            (Route::Download(n, k), _) => self.work.download(&caller, n, k, conn.slot.cut.clone()).await.map(file),
            (_, Asked::File(upload, body)) => {
                let done = self.work.upload(&caller, upload, body).await;
                // Some of the file may still be on its way.
                conn.unread.fetch_or(done.is_err(), Ordering::SeqCst);
                return done.map_or_else(|refused| last(refusal(No::Refused(refused))), json);
            }
            (_, Asked::Whole(body)) => self.work.answer(&caller, route, body).await.map(json),
        };
        done.unwrap_or_else(|refused| {
            let answer = refusal(No::Refused(refused));
            if answer.status() == StatusCode::UNAUTHORIZED { last(answer) } else { answer }
        })
    }

    /// Before any token is looked at: the protocol, whether the messenger is open, what checks a token, and the token.
    fn knock<'h>(&self, conn: &Conn, stop: &CancellationToken, head: &'h request::Parts) -> Result<Knock<'h>, No> {
        if only(&head.headers, VERSION_HEADER) != Some(VERSION.to_string().as_str()) {
            return Err(self.refused(conn, None, Code::BadRequest, "this relay speaks another version of the messenger: update ai-env"));
        }
        if stop.is_cancelled() {
            return Err(self.refused(conn, None, Code::Off, "the messenger stops: try again in a minute"));
        }
        self.work.open().map_err(No::Refused)?;
        let Some((key, revoked)) = self.house.keys() else {
            return Err(self.refused(conn, None, Code::Off, "the messenger has no keys to check a token with"));
        };
        let Some(text) = only(&head.headers, AUTHORIZATION).and_then(|v| v.strip_prefix("Bearer ")) else {
            return Err(self.no_token(conn, None, Code::TokenRefused));
        };
        let now = self.house.now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        Ok(Knock { key, revoked, text, now })
    }

    /// Everything before a body: what is asked for, by whom, and whether that name may ask now.
    async fn enter(&self, conn: &Conn, stop: &CancellationToken, head: &request::Parts) -> Result<(Route, W::Caller, String), No> {
        if head.version != Version::HTTP_11 {
            return Err(No::Bare(StatusCode::HTTP_VERSION_NOT_SUPPORTED));
        }
        let route = route(&head.method, &head.uri).map_err(No::Bare)?;
        let Knock { key, revoked, text, now } = self.knock(conn, stop, head)?;
        let token = match token::verify(text, &key.ring, &revoked.revoked, self.house.relay_id(), now) {
            Ok(token) => token,
            Err(refusal) => {
                return Err(self.no_token(conn, refusal.name.as_deref(), token::code_of(refusal.fault)));
            }
        };
        let name = token.claims.sub.clone();
        // The owner signed it: while the table is asked about it, the place goes to nobody else. So it counts among its
        // name's from here on, or one name could hold all of them.
        let too_many = || self.refused(conn, Some(&name), Code::Busy, "this name has too many connections at once: try again");
        if !conn.slot.hold(&name) {
            return Err(too_many());
        }
        let admitted = self.work.admit(token, route).await;
        if admitted.is_err() {
            // A blocked name's token and a replaced one are no good tokens.
            conn.slot.release();
        }
        let caller = admitted.map_err(No::Refused)?;
        if !conn.slot.prove(&name) {
            return Err(too_many());
        }
        if route == Route::Listen && !conn.slot.listen() {
            return Err(self.refused(conn, Some(&name), Code::Busy, "too many agents listen: try again later"));
        }
        Ok((route, caller, name))
    }

    /// `POST /v1/call`: a data source for the owner's panel, whose token is an agent token of the one name that may do this
    /// without a chat's session. So whoever has an agent's token opens nothing here. Any refusal before the source is asked
    /// is the connection's last answer.
    async fn call(&self, conn: &Conn, stop: &CancellationToken, head: &request::Parts, body: Incoming) -> Result<Response<Out>, No> {
        if head.version != Version::HTTP_11 {
            return Err(No::Bare(StatusCode::HTTP_VERSION_NOT_SUPPORTED));
        }
        if head.uri.authority().is_some() || head.uri.query().is_some() {
            return Err(No::Bare(StatusCode::NOT_FOUND));
        }
        if head.method != Method::POST {
            return Err(No::Bare(StatusCode::METHOD_NOT_ALLOWED));
        }
        let Knock { key, revoked, text, now } = self.knock(conn, stop, head)?;
        let trust = Trust::Relay { ring: &key.ring, revoked: &revoked.revoked };
        let agent = agent_jwt::verify(text, trust, self.house.relay_id(), now).map_err(|refusal| {
            let code = match refusal.fault {
                AgentFault::Expired => Code::TokenEnded,
                AgentFault::Revoked => Code::TokenRevoked,
                _ => Code::TokenRefused,
            };
            self.no_token(conn, None, code)
        })?;
        let refused = |code, text| self.refused(conn, None, code, text);
        if agent.claims.sub != CALL_NAME {
            return Err(refused(Code::NotAllowed, "this call is for the owner's panel alone"));
        }
        // No name of the messenger begins so: its agents lose no connection to the panel, whatever they are called.
        if !conn.slot.prove(&format!("{CALL} {CALL_NAME}")) {
            return Err(refused(Code::Busy, "too many calls at once: try again"));
        }
        let len = match body.size_hint().exact().map(usize::try_from) {
            None | Some(Ok(0)) => return Err(refused(Code::BadRequest, "this request needs a body and its content-length")),
            Some(Ok(len)) if len <= CALL_BODY_MAX => len,
            Some(_) => return Err(refused(Code::TooLarge, "the request is too large")),
        };
        let Held { bytes, place } = self.arrive(conn, None, body, len, &self.calls, CALL_PLACE).await?;
        let asked = serde_json::from_slice::<SourceCall>(&bytes).map_err(|_| refused(Code::BadRequest, "this is no call of a data source"))?;
        // What the relay says here is in its own record of calls.
        Ok(match self.house.look(agent, text.to_string(), asked).await {
            Ok(answer) => {
                let mut place = place;
                if let Some(place) = &mut place {
                    place.shrink(answer.len());
                }
                json(Held { bytes: answer.into(), place })
            }
            Err(no) => refusal(No::Refused(no)),
        })
    }

    /// A file's bytes: how many they are has to be said before them.
    fn file(&self, conn: &Conn, name: &str, body: Incoming) -> Result<Arriving, No> {
        match body.size_hint().exact() {
            None | Some(0) => Err(self.refused(conn, Some(name), Code::BadRequest, "this request needs a body and its content-length")),
            Some(size) if size > TRANSFER_BYTES_MAX => Err(self.refused(conn, Some(name), Code::TooLarge, "the file is too large")),
            Some(size) => Ok(Arriving::new(size, body)),
        }
    }

    /// The request's body, whole, in a place of three times its length that it had before it was read.
    async fn body(&self, conn: &Conn, route: Route, caller: &W::Caller, name: &str, body: Incoming) -> Result<Held, No> {
        let refused = |code, text| Err(self.refused(conn, Some(name), code, text));
        let wanted = matches!(route, Route::Present | Route::Files | Route::Send | Route::Report(_));
        // Without a `content-length` hyper says 0, and None for chunks, which name no length.
        let length = body.size_hint().exact();
        let len = match (wanted, length.map(usize::try_from)) {
            (false, Some(Ok(0))) => return Ok(Held::from(Vec::new())),
            (false, _) => return refused(Code::BadRequest, "this request takes no body"),
            (true, None | Some(Ok(0))) => return refused(Code::BadRequest, "this request needs a body and its content-length"),
            (true, Some(Ok(len))) if len <= BODY_MAX => len,
            (true, Some(_)) => return refused(Code::TooLarge, "the request is too large"),
        };
        self.arrive(conn, Some(name), body, len, self.work.room(caller), 3 * len).await
    }

    /// The `len` bytes of a body, once `room` has a place of `size` for them and for what is made of them.
    async fn arrive(&self, conn: &Conn, name: Option<&str>, body: Incoming, len: usize, room: &Room, size: usize) -> Result<Held, No> {
        let refused = |code, text| Err(self.refused(conn, name, code, text));
        let Some(place) = room.take(size, ms(self.limits.place_ms)).await else {
            return refused(Code::Busy, "too many requests at once: try again");
        };
        match tokio::time::timeout(ms(self.limits.body_ms), whole(body, len)).await {
            Ok(Some(bytes)) => Ok(Held { bytes, place: Some(place) }),
            // The caller is gone: nobody hears this, and it is no refusal for the record.
            Ok(None) => Err(No::Bare(StatusCode::BAD_REQUEST)),
            Err(_) => refused(Code::Busy, "the body took too long: try again"),
        }
    }

    /// A listener's lines as an answer.
    fn lines(&self, lines: W::Lines) -> Response<Out> {
        self.listening.fetch_add(1, Ordering::SeqCst);
        let (out, next) = mpsc::channel(1);
        let pump = pump(lines, out, Listening(Arc::clone(&self.listening)));
        response(StatusCode::OK, "application/x-ndjson", Out::Lines { pump: Some(Box::pin(pump)), next })
    }

    /// A refusal of the face's own, which the record hears of.
    fn refused(&self, conn: &Conn, name: Option<&str>, code: Code, text: &str) -> No {
        self.work.refused(name, conn.slot.from, code);
        No::Refused(Refused { code, text: text.into(), name: None, until: None })
    }

    /// A refusal for the token. That of a missing or a forged one is the same whatever is wrong with it.
    fn no_token(&self, conn: &Conn, name: Option<&str>, code: Code) -> No {
        let text = match code {
            Code::TokenEnded => "the token has ended",
            Code::TokenRevoked => "the token was revoked",
            _ => "the token was refused",
        };
        self.refused(conn, name, code, text)
    }
}

/// A request whose token can be checked now.
struct Knock<'h> {
    key: Arc<AgentKey>,
    revoked: Arc<AgentRevoked>,
    /// The token, as it was sent.
    text: &'h str,
    now: u64,
}

/// What a request brings.
enum Asked {
    /// A body that is here, empty for most.
    Whole(Held),
    /// A file that is on its way.
    File(uuid::Uuid, Arriving),
}

/// Why there is no ordinary answer.
enum No {
    /// No such path or method, or another HTTP: the status alone, which says nothing of the service.
    Bare(StatusCode),
    /// A refusal with its reason.
    Refused(Refused),
}

/// One connection, as its requests see it.
struct Conn {
    slot: Slot,
    /// A body was left unread ([`Pipe::linger`]).
    unread: Arc<AtomicBool>,
}

/// The answer to a refused request.
fn refusal(no: No) -> Response<Out> {
    match no {
        No::Bare(status) => response(status, "text/plain", Out::Whole(None)),
        No::Refused(r) => {
            let status = StatusCode::from_u16(r.code.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let body = ErrorBody { error: ErrorInfo { code: r.code, text: r.text, name: r.name, until: r.until } };
            response(status, "application/json", Out::Whole(serde_json::to_vec(&body).ok().map(Held::from)))
        }
    }
}

/// The last answer on its connection.
fn last(mut answer: Response<Out>) -> Response<Out> {
    answer.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
    if answer.status() == StatusCode::HTTP_VERSION_NOT_SUPPORTED {
        // To an HTTP/1.0 client that asks for it hyper would promise to stay, whatever the line above says.
        *answer.version_mut() = Version::HTTP_10;
    }
    answer
}

/// One JSON text as an answer.
fn json(answer: Held) -> Response<Out> {
    response(StatusCode::OK, "application/json", Out::Whole(Some(answer)))
}

/// An answer. hyper adds `date`, and `content-length` or the chunks.
fn response(status: StatusCode, kind: &'static str, out: Out) -> Response<Out> {
    let mut answer = Response::new(out);
    *answer.status_mut() = status;
    answer.headers_mut().insert(VERSION_HEADER, HeaderValue::from(VERSION));
    answer.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    answer
}

/// Bytes in pieces as an answer.
fn file(mut leaving: Leaving) -> Response<Out> {
    let headers = std::mem::take(&mut leaving.headers);
    let mut answer = response(StatusCode::OK, "application/octet-stream", Out::File { left: leaving.size, file: leaving });
    for (name, value) in headers {
        if let Ok(value) = HeaderValue::try_from(value) {
            answer.headers_mut().insert(name, value);
        }
    }
    answer
}

/// The one value of a header; none if it is missing, there twice, or no plain text.
fn only(headers: &HeaderMap, name: impl AsHeaderName) -> Option<&str> {
    let mut all = headers.get_all(name).iter();
    match (all.next(), all.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}

/// The route of a method and a target, each in its one form. 404 for another target, 405 for another method.
fn route(method: &Method, target: &Uri) -> Result<Route, StatusCode> {
    let (path, query) = (target.path(), target.query());
    // A target with a host in it is meant for a proxy.
    if target.authority().is_some() || (query.is_some() && path != "/v1/messages") {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut steps = path.strip_prefix("/v1/").ok_or(StatusCode::NOT_FOUND)?.split('/');
    let steps = [steps.next(), steps.next(), steps.next(), steps.next(), steps.next()];
    let (get, post) = match steps {
        [Some("files"), Some(upload), None, ..] => {
            // In its one form: the crate reads others too.
            let upload = uuid::Uuid::try_parse(upload).ok().filter(|id| id.to_string() == upload).ok_or(StatusCode::NOT_FOUND)?;
            return if *method == Method::PUT { Ok(Route::Upload(upload)) } else { Err(StatusCode::METHOD_NOT_ALLOWED) };
        }
        [Some("present"), None, ..] => (None, Some(Route::Present)),
        [Some("files"), None, ..] => (None, Some(Route::Files)),
        [Some("listen"), None, ..] => (Some(Route::Listen), None),
        [Some("messages"), None, ..] => (query.and_then(after).map(|after| Route::Waiting { after }), query.is_none().then_some(Route::Send)),
        [Some("messages"), Some(n), None, ..] => (number(n).map(Route::Message), None),
        [Some("messages"), Some(n), Some("status"), None, _] => (number(n).map(Route::Status), None),
        [Some("messages"), Some(n), Some("state"), None, _] => (None, number(n).map(Route::Report)),
        [Some("messages"), Some(n), Some("files"), Some(k), None] => {
            let file = number(k).and_then(|k| u32::try_from(k).ok());
            (number(n).zip(file).map(|(n, k)| Route::Download(n, k)), None)
        }
        _ => (None, None),
    };
    let asked = match *method {
        Method::GET => get,
        Method::POST => post,
        _ => None,
    };
    asked.ok_or(if get.or(post).is_some() { StatusCode::METHOD_NOT_ALLOWED } else { StatusCode::NOT_FOUND })
}

/// `state=waiting`, or `state=waiting&after=N`: its `N`, 0 without one.
fn after(query: &str) -> Option<u64> {
    match query.strip_prefix("state=waiting")? {
        "" | "&after=0" => Some(0),
        rest => number(rest.strip_prefix("&after=")?),
    }
}

/// A number from 1, as this protocol writes it: digits alone, no zero before them.
fn number(text: &str) -> Option<u64> {
    let plain = !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit());
    if plain { text.parse().ok() } else { None }
}

/// A body of `len` bytes; none if it ends early.
async fn whole(mut body: Incoming, len: usize) -> Option<Bytes> {
    let mut bytes = Vec::with_capacity(len);
    while let Some(frame) = body.frame().await {
        // Trailers come after chunks alone, and those were refused.
        if let Ok(data) = frame.ok()?.into_data() {
            bytes.extend_from_slice(&data);
        }
    }
    (bytes.len() == len).then(|| bytes.into())
}

/// Bytes on their way out. hyper drops them when the last one went into the connection's TLS buffer, and with them go their
/// place, `left` and `there`.
struct Piece {
    bytes: Bytes,
    _place: Option<Place>,
    _left: Option<oneshot::Sender<Infallible>>,
    /// Of a file: who counts what has left, and what tells of the last piece's end.
    moved: Option<(Arc<Moved>, mpsc::Sender<Infallible>)>,
}

impl Buf for Piece {
    fn remaining(&self) -> usize {
        self.bytes.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.bytes.chunk()
    }

    fn advance(&mut self, n: usize) {
        self.bytes.advance(n);
        if let Some((moved, _)) = &self.moved {
            moved.left(n);
        }
    }
}

/// An answer's body.
enum Out {
    /// One text, or nothing.
    Whole(Option<Held>),
    /// A listener's lines: `pump` puts one after the other into `next`.
    Lines { pump: Option<Pin<Box<dyn Future<Output = ()> + Send>>>, next: mpsc::Receiver<Piece> },
    /// A file, of which `left` bytes were not given out yet.
    File { left: u64, file: Leaving },
}

/// A file that ended before its last byte: hyper closes the connection, so that the caller sees it.
#[derive(Debug, thiserror::Error)]
#[error("the file broke off")]
struct BrokeOff;

impl Body for Out {
    type Data = Piece;
    type Error = BrokeOff;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Piece>, BrokeOff>>> {
        let piece = match self.get_mut() {
            Out::Whole(held) => held.take().map(|held| Piece { bytes: held.bytes, _place: held.place, _left: None, moved: None }),
            Out::File { left: 0, .. } => None,
            Out::File { left, file } => {
                let next = ready!(file.next.poll_recv(cx)).filter(|bytes| bytes.len() as u64 <= *left);
                let Some(bytes) = next else { return Poll::Ready(Some(Err(BrokeOff))) };
                *left -= bytes.len() as u64;
                Some(Piece { bytes, _place: None, _left: None, moved: Some((Arc::clone(&file.moved), file.there.clone())) })
            }
            Out::Lines { pump, next } => {
                if pump.as_mut().is_some_and(|pump| pump.as_mut().poll(cx).is_ready()) {
                    *pump = None;
                }
                ready!(next.poll_recv(cx))
            }
        };
        Poll::Ready(piece.map(|piece| Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Out::Whole(None) | Out::File { left: 0, .. })
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Out::Whole(held) => SizeHint::with_exact(held.as_ref().map_or(0, |held| held.bytes.len() as u64)),
            Out::Lines { .. } => SizeHint::default(),
            Out::File { left, .. } => SizeHint::with_exact(*left),
        }
    }
}

/// Hands over one line, waits until it has left, then asks for the next.
async fn pump(mut lines: impl Lines, out: mpsc::Sender<Piece>, _count: Listening) {
    while let Some(line) = lines.next().await {
        let (left, gone) = oneshot::channel();
        if out.send(Piece { bytes: line.bytes, _place: line.place, _left: Some(left), moved: None }).await.is_err() {
            return;
        }
        // Nothing is ever sent: it ends when the line is dropped.
        let _ = gone.await;
    }
}

/// One listening connection in the count, until it is dropped.
struct Listening(Arc<AtomicU32>);

impl Drop for Listening {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The socket under TLS. It cuts a reader that takes nothing for `stuck`, whatever is on its way to it, and lets the last
/// answer arrive where a body was left unread ([`LINGER`]).
struct Pipe<IO> {
    io: IO,
    stuck: Duration,
    /// Runs while the socket takes nothing.
    stall: Option<Pin<Box<Sleep>>>,
    unread: Arc<AtomicBool>,
    /// Runs from the end of our side on, if a body was left unread.
    linger: Option<Pin<Box<Sleep>>>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Pipe<IO> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Pipe<IO> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.io).poll_write(cx, buf);
        if written.is_ready() {
            self.stall = None;
            return written;
        }
        let stuck = self.stuck;
        let stall = self.stall.get_or_insert_with(|| Box::pin(tokio::time::sleep(stuck)));
        stall.as_mut().poll(cx).map(|()| Err(io::ErrorKind::TimedOut.into()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.linger.is_none() {
            ready!(Pin::new(&mut this.io).poll_shutdown(cx))?;
            if !this.unread.load(Ordering::SeqCst) {
                return Poll::Ready(Ok(()));
            }
        }
        let linger = this.linger.get_or_insert_with(|| Box::pin(tokio::time::sleep(LINGER)));
        while linger.as_mut().poll(cx).is_pending() {
            let mut scrap = [0u8; 2_048];
            let mut buf = ReadBuf::new(&mut scrap);
            if ready!(Pin::new(&mut this.io).poll_read(cx, &mut buf)).is_err() || buf.filled().is_empty() {
                break;
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Who is here: the counts of connections, each side's for itself.
struct Door {
    callers: Callers,
    limits: FaceLimits,
    inside: Mutex<Inside>,
}

struct Inside {
    /// The connections by their numbers, so the first is the oldest. They are few: whatever has to be known is counted.
    conns: BTreeMap<u64, Live>,
    /// The last number.
    last: u64,
    /// The new connections of the bastion, and of the MicroVMs.
    buckets: (TokenBucket, TokenBucket),
}

/// One connection.
struct Live {
    from: From,
    /// Whose token was shown on it last; none while it is unproven.
    name: Option<String>,
    /// Whose token it shows now: it is the owner's, and the table is asked about it.
    held: Option<String>,
    /// It is a listener's.
    listens: bool,
    /// Its place goes to another one.
    cut: CancellationToken,
}

impl Live {
    fn is_unproven(&self) -> bool {
        self.name.is_none() && self.held.is_none()
    }

    /// Whether it counts among this name's.
    fn is_of(&self, name: &str) -> bool {
        [&self.name, &self.held].into_iter().any(|of| of.as_deref() == Some(name))
    }
}

impl Inside {
    /// A side's new connections.
    fn bucket(&mut self, from: From) -> &mut TokenBucket {
        match from {
            From::Bastion => &mut self.buckets.0,
            From::Inside => &mut self.buckets.1,
        }
    }

    /// The connections of a side.
    fn of(&self, from: From) -> impl Iterator<Item = (&u64, &Live)> {
        self.conns.iter().filter(move |(_, conn)| conn.from == from)
    }
}

impl Door {
    fn new(callers: Callers, limits: FaceLimits) -> Arc<Door> {
        let now = Instant::now();
        let bucket = |side: &SideLimits| TokenBucket::new(side.accepts_burst, side.accepts_per_min, now);
        let buckets = (bucket(&limits.bastion), bucket(&limits.inside));
        Arc::new(Door { callers, limits, inside: Mutex::new(Inside { conns: BTreeMap::new(), last: 0, buckets }) })
    }

    fn inside(&self) -> MutexGuard<'_, Inside> {
        self.inside.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a new connection of a side. The counts come before the bucket: many agents connect at once after a
    /// restart, and those that have to come again pay nothing for it.
    ///
    /// When all places are taken, the oldest connection that showed no token yet gives up its own: else a few that only
    /// connect would keep everybody out. An agent needs its place among the unproven for a moment, and new ones come only as
    /// fast as the bucket gives them.
    fn enter(self: &Arc<Self>, from: From, now: Instant) -> Option<Slot> {
        let l = self.limits.of(from);
        let mut inside = self.inside();
        let unproven = || inside.of(from).filter(|(_, conn)| conn.is_unproven());
        let full = inside.of(from).count() >= l.conns as usize || unproven().count() >= l.unproven as usize;
        let oldest = if full { Some(unproven().next().map(|(number, _)| *number)?) } else { None };
        if !inside.bucket(from).take(now) {
            return None;
        }
        let gone = oldest.and_then(|number| inside.conns.remove(&number));
        if let Some(gone) = &gone {
            gone.cut.cancel();
        }
        inside.last += 1;
        let (number, cut) = (inside.last, CancellationToken::new());
        inside.conns.insert(number, Live { from, name: None, held: None, listens: false, cut: cut.clone() });
        Some(Slot { door: Arc::clone(self), from, number, cut, pushed: gone.is_some() })
    }
}

/// A connection's place at the door, until it is dropped.
struct Slot {
    door: Arc<Door>,
    from: From,
    number: u64,
    /// The place went to another connection, or a file ended before its time.
    cut: CancellationToken,
    /// Another connection lost its place for this one.
    pushed: bool,
}

impl Slot {
    /// A token of `name` that the owner signed: while the table is asked about it, the connection keeps its place and counts
    /// among the name's. False if the name has as many of this side as it may have already, or if the place is gone.
    fn hold(&self, name: &str) -> bool {
        let mut inside = self.door.inside();
        let others = inside.of(self.from).filter(|(number, conn)| **number != self.number && conn.is_of(name)).count();
        let may = others < self.door.limits.conns_per_name as usize;
        inside.conns.get_mut(&self.number).filter(|_| may).map(|conn| conn.held = Some(name.into())).is_some()
    }

    /// The token is no good one: the connection is what it was before.
    fn release(&self) {
        if let Some(conn) = self.door.inside().conns.get_mut(&self.number) {
            conn.held = None;
        }
    }

    /// A good token of `name`: the connection is this name's from now on, and counts among the unproven no more. False as
    /// for [`hold`](Self::hold).
    fn prove(&self, name: &str) -> bool {
        let may = self.hold(name);
        if let Some(conn) = self.door.inside().conns.get_mut(&self.number).filter(|_| may) {
            conn.name = conn.held.take();
        }
        may
    }

    /// The connection is a listener's from now on, unless its side has enough of them. One that this name has already does
    /// not count: this one ends it.
    fn listen(&self) -> bool {
        let mut inside = self.door.inside();
        let Some(name) = inside.conns.get(&self.number).map(|conn| conn.name.clone()) else { return false };
        let others = inside.of(self.from).filter(|(_, conn)| conn.listens && conn.name != name).count();
        let may = others < self.door.limits.of(self.from).listeners as usize;
        inside.conns.get_mut(&self.number).filter(|_| may).map(|conn| conn.listens = true).is_some()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.door.inside().conns.remove(&self.number);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_env_messenger::token::Claims;
    use ai_env_worker::agent_jwt::RingKey;
    use ai_env_worker::agent_lists::{Revoked, RevokedEntry};
    use std::collections::VecDeque;
    use std::sync::OnceLock;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::net::TcpStream;
    use tokio_rustls::client::TlsStream;

    use crate::test_certs::{tls_pem, Ca};
    use crate::test_keys::{key_seed, test_mldsa_key};

    const NOW: u64 = 1_800_000_000;
    const RELAY: &str = "relay-test";
    const JTI: &str = "0199a1b2-0000-7000-8000-00000000000a";
    /// The ring's key, and one that is in no ring.
    const KEY: u8 = 20;
    const OTHER_KEY: u8 = 21;
    const KIB: usize = 1_024;

    /// The bastion is `::1` and a MicroVM is `127.0.0.1`, so that a test over real sockets can be both.
    fn callers() -> Callers {
        Callers::read(|name| Some(if name.ends_with("BASTION") { "::1" } else { "127.0.0.1/32" }.into())).expect("both sides")
    }

    fn ip(from: From) -> IpAddr {
        match from {
            From::Bastion => std::net::Ipv6Addr::LOCALHOST.into(),
            From::Inside => std::net::Ipv4Addr::LOCALHOST.into(),
        }
    }

    /// The messenger's TLS settings, and a client's that trusts them.
    fn tls() -> &'static (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        static TLS: OnceLock<(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>)> = OnceLock::new();
        TLS.get_or_init(|| {
            let ca = Ca::new("test relay CA", key_seed(11));
            let pem = tls_pem(&ca.leaf(1, &["ai-env-relay"], &[], key_seed(12)), &ca);
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.cert_der.clone().into()).expect("a root");
            let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(ai_env_worker::tls::relay_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth();
            client.alpn_protocols = vec![b"http/1.1".to_vec()];
            (crate::tls::server_config(pem.as_bytes()).expect("the relay's TLS").messenger, Arc::new(client))
        })
    }

    struct TestHouse(Mutex<Option<(Arc<AgentKey>, Arc<AgentRevoked>)>>);

    impl TestHouse {
        fn new(revoked: &[RevokedEntry]) -> Arc<TestHouse> {
            let key = test_mldsa_key(KEY).public_key().clone();
            let ring = vec![RingKey { iss: "mac".into(), kid: key.kid(), key, not_after: NOW + 90 * 86_400, allow: Some(vec![]), restricted: vec![] }];
            let revoked = AgentRevoked { entries: revoked.to_vec(), revoked: Revoked::new(revoked) };
            Arc::new(TestHouse(Mutex::new(Some((Arc::new(AgentKey { entries: vec![], ring }), Arc::new(revoked))))))
        }
    }

    impl House for TestHouse {
        fn tls(&self) -> Option<Arc<rustls::ServerConfig>> {
            Some(Arc::clone(&tls().0))
        }
        fn keys(&self) -> Option<(Arc<AgentKey>, Arc<AgentRevoked>)> {
            self.0.lock().unwrap().clone()
        }
        fn relay_id(&self) -> &str {
            RELAY
        }
        fn now(&self) -> SystemTime {
            SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
        }
        fn look(&self, _: VerifiedAgent, _: String, _: SourceCall) -> Look<'_> {
            unreachable!("tests/panel.rs has the calls")
        }
    }

    /// Work that notes what it was asked, and answers what the test put there.
    #[derive(Default)]
    struct TestWork {
        room: Option<Room>,
        off: AtomicBool,
        opened: AtomicU32,
        /// Name, route, body, and the bytes of the body's place.
        asked: Mutex<Vec<(String, Route, Vec<u8>)>>,
        refused: Mutex<Vec<(Option<String>, From, Code)>>,
        /// Whom a limit of the door kept out or cut.
        crowded: Mutex<Vec<From>>,
        /// The next answers. Without one it is `{}`.
        answers: Mutex<VecDeque<Result<Held, Refused>>>,
        /// An answer takes this long.
        slow: Mutex<Duration>,
        /// The look at a token's name takes this long.
        admits_in: Mutex<Duration>,
        /// Answers and listeners that were dropped before their end.
        dropped: Arc<AtomicU32>,
        lines: Mutex<Option<mpsc::Receiver<Held>>>,
        /// How often the next line was asked for.
        lines_asked: Arc<AtomicU32>,
        /// The next file that somebody asks for.
        file: Mutex<Option<Leaving>>,
        /// An upload is refused after this many bytes of it.
        takes: Mutex<Option<usize>>,
        /// What ends the connection of the last file.
        cut: Mutex<Option<CancellationToken>>,
    }

    /// Counts its own drop, unless it was told that all is well.
    struct Unfinished(Arc<AtomicU32>, bool);

    impl Drop for Unfinished {
        fn drop(&mut self) {
            if !self.1 {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    struct TestLines(mpsc::Receiver<Held>, Arc<AtomicU32>, Unfinished);

    impl Lines for TestLines {
        async fn next(&mut self) -> Option<Held> {
            self.1.fetch_add(1, Ordering::SeqCst);
            let line = self.0.recv().await;
            self.2.1 = line.is_none();
            line
        }
    }

    fn no(code: Code) -> Refused {
        Refused { code, text: "a test's refusal".into(), name: None, until: None }
    }

    impl Work for TestWork {
        type Caller = String;
        type Lines = TestLines;

        fn open(&self) -> Result<(), Refused> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            if self.off.load(Ordering::SeqCst) { Err(no(Code::Off)) } else { Ok(()) }
        }

        async fn admit(&self, token: Verified, _route: Route) -> Result<String, Refused> {
            let slow = *self.admits_in.lock().unwrap();
            tokio::time::sleep(slow).await;
            match token.claims.sub.as_str() {
                "blocked" => Err(no(Code::TokenRevoked)),
                "older" => Err(no(Code::TokenReplaced)),
                "hasty" => Err(no(Code::Busy)),
                name => Ok(name.into()),
            }
        }

        fn room<'a>(&'a self, _caller: &'a String) -> &'a Room {
            self.room.as_ref().expect("a room")
        }

        async fn answer(&self, caller: &String, route: Route, body: Held) -> Result<Held, Refused> {
            self.asked.lock().unwrap().push((caller.clone(), route, body.bytes.to_vec()));
            let mut unfinished = Unfinished(Arc::clone(&self.dropped), false);
            let slow = *self.slow.lock().unwrap();
            tokio::time::sleep(slow).await;
            unfinished.1 = true;
            self.answers.lock().unwrap().pop_front().unwrap_or_else(|| Ok(b"{}".to_vec().into()))
        }

        async fn listen(&self, _caller: &String) -> Result<TestLines, Refused> {
            let lines = self.lines.lock().unwrap().take().ok_or_else(|| no(Code::Busy))?;
            Ok(TestLines(lines, Arc::clone(&self.lines_asked), Unfinished(Arc::clone(&self.dropped), false)))
        }

        async fn upload(&self, caller: &String, upload: uuid::Uuid, mut body: Arriving) -> Result<Held, Refused> {
            let mut unfinished = Unfinished(Arc::clone(&self.dropped), false);
            let (size, takes) = (body.size, *self.takes.lock().unwrap());
            let mut bytes = Vec::new();
            while bytes.len() < takes.unwrap_or(usize::MAX) {
                let Some(more) = body.next().await else { break };
                bytes.extend_from_slice(&more);
            }
            unfinished.1 = true;
            let whole = bytes.len() as u64 == size;
            self.asked.lock().unwrap().push((caller.clone(), Route::Upload(upload), bytes));
            if whole { Ok(b"{}".to_vec().into()) } else { Err(no(Code::SecretFound)) }
        }

        async fn download(&self, caller: &String, n: u64, k: u32, cut: CancellationToken) -> Result<Leaving, Refused> {
            self.asked.lock().unwrap().push((caller.clone(), Route::Download(n, k), vec![]));
            let leaving = self.file.lock().unwrap().take().ok_or_else(|| no(Code::NoSuchMessage))?;
            *self.cut.lock().unwrap() = Some(cut);
            Ok(leaving)
        }

        fn refused(&self, name: Option<&str>, from: From, code: Code) {
            self.refused.lock().unwrap().push((name.map(String::from), from, code));
        }

        fn crowded(&self, from: From) {
            self.crowded.lock().unwrap().push(from);
        }
    }

    /// What says of a file what it is: the service's own header.
    const WHAT: (&str, &str) = ("ai-env-msg-file", "what it is");

    impl TestWork {
        fn asked(&self) -> Vec<(String, Route, Vec<u8>)> {
            std::mem::take(&mut *self.asked.lock().unwrap())
        }

        fn refused_now(&self) -> Vec<(Option<String>, Code)> {
            std::mem::take(&mut *self.refused.lock().unwrap()).into_iter().map(|(name, _, code)| (name, code)).collect()
        }

        fn refused_from(&self) -> Vec<From> {
            std::mem::take(&mut *self.refused.lock().unwrap()).into_iter().map(|(_, from, _)| from).collect()
        }

        fn crowded_now(&self) -> Vec<From> {
            std::mem::take(&mut *self.crowded.lock().unwrap())
        }

        /// The next one who asks for a file gets this one: `size` bytes, that the test sends, and what counts them. The last
        /// ends when nothing of the file is in the connection any more.
        fn will_give(&self, size: u64) -> (mpsc::Sender<Bytes>, Arc<Moved>, mpsc::Receiver<Infallible>) {
            let (out, next) = mpsc::channel(4);
            let (there, gone) = mpsc::channel(1);
            let moved = Arc::new(Moved::new());
            *self.file.lock().unwrap() = Some(Leaving { size, headers: vec![(WHAT.0, WHAT.1.into())], next, moved: Arc::clone(&moved), there });
            (out, moved, gone)
        }

        fn will_answer(&self, answer: Result<Held, Refused>) {
            self.answers.lock().unwrap().push_back(answer);
        }

        fn dropped(&self) -> u32 {
            self.dropped.load(Ordering::SeqCst)
        }
    }

    struct Rig {
        face: Arc<Face<TestWork>>,
        work: Arc<TestWork>,
        house: Arc<TestHouse>,
        room: Room,
        stop: CancellationToken,
    }

    impl Rig {
        fn new() -> Rig {
            Rig::with(FaceLimits::default(), 3 * KIB * KIB, &[])
        }

        fn with(limits: FaceLimits, room: usize, revoked: &[RevokedEntry]) -> Rig {
            let (house, room) = (TestHouse::new(revoked), Room::new(room));
            let work = Arc::new(TestWork { room: Some(room.clone()), ..TestWork::default() });
            let face = Face::new(Arc::clone(&house) as Arc<dyn House>, Arc::clone(&work), callers(), limits);
            Rig { face, work, house, room, stop: CancellationToken::new() }
        }

        /// A connection in memory, whose socket holds `buffer` bytes in each direction.
        fn dial(&self, from: From, buffer: usize) -> Option<DuplexStream> {
            let (near, far) = tokio::io::duplex(buffer);
            let slot = self.face.admit(ip(from))?;
            tokio::spawn(Arc::clone(&self.face).connection(far, slot, self.stop.clone()));
            Some(near)
        }

        async fn connect(&self) -> Client<DuplexStream> {
            self.connect_with(64 * KIB).await
        }

        async fn connect_with(&self, buffer: usize) -> Client<DuplexStream> {
            Client::over(self.dial(From::Bastion, buffer).expect("admitted")).await
        }

        /// Everything that the connections held is free, at this instant: the clock stands while the tasks take their turns.
        async fn all_gone(&self) {
            for _ in 0..1_000 {
                tokio::task::yield_now().await;
            }
            assert_eq!(self.face.counts(), (0, 0));
            assert_eq!(self.room.free(), 3 * KIB * KIB);
        }
    }

    struct Client<IO> {
        stream: TlsStream<IO>,
        /// Read, and not looked at yet.
        rest: Vec<u8>,
    }

    /// An answer: its status, its head without `date`, whether it had one, its body.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Reply {
        status: u16,
        head: String,
        dated: bool,
        body: String,
    }

    impl Reply {
        fn header(&self, name: &str) -> Option<&str> {
            self.head.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        }

        fn code(&self) -> Option<Code> {
            serde_json::from_str::<ErrorBody>(&self.body).ok().map(|e| e.error.code)
        }

        fn closes(&self) -> bool {
            self.header("connection") == Some("close")
        }
    }

    impl<IO: AsyncRead + AsyncWrite + Unpin> Client<IO> {
        async fn over(io: IO) -> Client<IO> {
            Client::try_over(io).await.expect("a handshake")
        }

        async fn try_over(io: IO) -> io::Result<Client<IO>> {
            let name = rustls_pki_types::ServerName::try_from("ai-env-relay").expect("a name");
            let stream = tokio_rustls::TlsConnector::from(Arc::clone(&tls().1)).connect(name, io).await?;
            Ok(Client { stream, rest: vec![] })
        }

        async fn say(&mut self, raw: impl AsRef<[u8]>) {
            self.stream.write_all(raw.as_ref()).await.expect("written");
            self.stream.flush().await.expect("written");
        }

        /// More bytes; false at the end of the connection.
        async fn more(&mut self) -> bool {
            self.rest.reserve(16 * KIB);
            matches!(self.stream.read_buf(&mut self.rest).await, Ok(n) if n > 0)
        }

        /// Up to and with `end`; none if the connection ends before.
        async fn until(&mut self, end: &[u8]) -> Option<String> {
            loop {
                if let Some(at) = self.rest.windows(end.len()).position(|w| w == end) {
                    return Some(String::from_utf8(self.rest.drain(..at + end.len()).collect()).expect("text"));
                }
                if !self.more().await {
                    return None;
                }
            }
        }

        /// The next answer's head.
        async fn head(&mut self) -> Option<Reply> {
            let head = self.until(b"\r\n\r\n").await?;
            let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).expect("a status");
            let dated = head.lines().any(|line| line.starts_with("date: ") && line.ends_with(" GMT"));
            Some(Reply { status, head: head.lines().filter(|line| !line.starts_with("date: ")).collect::<Vec<_>>().join("\n"), dated, body: String::new() })
        }

        /// The next answer; none if the connection ends without one.
        async fn reply(&mut self) -> Option<Reply> {
            let mut reply = self.head().await?;
            let len = reply.header("content-length").expect("a length").parse::<usize>().expect("a number");
            reply.body = String::from_utf8(self.take(len).await.expect("the answer ended early")).expect("text");
            Some(reply)
        }

        /// The next `len` bytes; none if the connection ends before the last one.
        async fn take(&mut self, len: usize) -> Option<Vec<u8>> {
            while self.rest.len() < len {
                if !self.more().await {
                    return None;
                }
            }
            Some(self.rest.drain(..len).collect())
        }

        async fn ask(&mut self, raw: impl AsRef<[u8]>) -> Reply {
            self.say(raw).await;
            self.reply().await.expect("an answer")
        }

        /// The connection ends without another byte.
        async fn ended(&mut self) {
            assert!(!self.more().await && self.rest.is_empty(), "{:?}", String::from_utf8_lossy(&self.rest));
        }

        /// One chunk of a listener's answer.
        async fn chunk(&mut self) -> Option<String> {
            let size = self.until(b"\r\n").await?;
            let size = usize::from_str_radix(size.trim_end(), 16).expect("a size");
            while self.rest.len() < size + 2 {
                assert!(self.more().await, "the chunk ended early");
            }
            let chunk = self.rest.drain(..size + 2).collect();
            Some(String::from_utf8(chunk).expect("text").trim_end_matches("\r\n").to_string())
        }
    }

    fn claims(name: &str) -> Claims {
        let ttl = ai_env_messenger::limits::TOKEN_TTL_S;
        Claims { iss: "mac".into(), sub: name.into(), aud: token::audience(RELAY), iat: NOW, exp: NOW + ttl, ttl, jti: JTI.into(), per_hour: 60, to: vec!["lead".into()] }
    }

    /// The token of `claims` that names the ring's key and is signed by key number `signer`.
    fn token_by(signer: u8, claims: &Claims) -> String {
        let input = token::signing_input(&test_mldsa_key(KEY).public_key().kid(), claims).expect("claims");
        token::assemble(&input, &test_mldsa_key(signer).sign(input.as_bytes()).expect("signs"))
    }

    fn token_of(name: &str) -> String {
        token_by(KEY, &claims(name))
    }

    fn forged() -> String {
        token_by(OTHER_KEY, &claims("vm-1"))
    }

    /// A request with these header lines beside the version and the token.
    fn raw(line: &str, token: &str, headers: &[&str], body: &str) -> String {
        let more: String = headers.iter().map(|h| format!("{h}\r\n")).collect();
        format!("{line} HTTP/1.1\r\nhost: relay\r\nai-env-msg: 1\r\nauthorization: Bearer {token}\r\n{more}\r\n{body}")
    }

    fn get(path: &str, token: &str) -> String {
        raw(&format!("GET {path}"), token, &[], "")
    }

    fn post(path: &str, token: &str, body: &str) -> String {
        raw(&format!("POST {path}"), token, &[&format!("content-length: {}", body.len())], body)
    }

    /// Each request of the protocol, on one connection.
    #[tokio::test(start_paused = true)]
    async fn every_request_reaches_the_work_with_its_name_route_and_body() {
        let rig = Rig::new();
        let mut client = rig.connect().await;
        let token = token_of("vm-1");
        let asked = [
            (post("/v1/present", &token, "{}"), Route::Present, "{}"),
            (post("/v1/files", &token, "[1]"), Route::Files, "[1]"),
            (post("/v1/messages", &token, "[2]"), Route::Send, "[2]"),
            (get("/v1/messages?state=waiting", &token), Route::Waiting { after: 0 }, ""),
            (get("/v1/messages?state=waiting&after=0", &token), Route::Waiting { after: 0 }, ""),
            (get("/v1/messages?state=waiting&after=17", &token), Route::Waiting { after: 17 }, ""),
            (get("/v1/messages/17", &token), Route::Message(17), ""),
            (get("/v1/messages/17/status", &token), Route::Status(17), ""),
            (post("/v1/messages/17/state", &token, "[3]"), Route::Report(17), "[3]"),
        ];
        for (request, route, body) in asked {
            rig.work.will_answer(Ok(format!("{{\"route\":\"{route:?}\"}}").into_bytes().into()));
            let reply = client.ask(request).await;
            assert_eq!((reply.status, reply.header("ai-env-msg"), reply.dated), (200, Some("1"), true), "{route:?}");
            assert_eq!((reply.header("content-type"), reply.closes()), (Some("application/json"), false), "{route:?}");
            assert_eq!(reply.body, format!("{{\"route\":\"{route:?}\"}}"));
            assert_eq!(rig.work.asked(), [("vm-1".into(), route, body.as_bytes().to_vec())]);
        }
        assert!(rig.work.refused_now().is_empty());
        assert_eq!(rig.face.counts(), (1, 0));
        drop(client);
        rig.all_gone().await;
    }

    #[test]
    fn a_target_has_one_form() {
        let of = |method: &str, target: &str| route(&method.parse().expect("a method"), &target.parse().expect("a target")).map_err(|s| s.as_u16());
        for other in [
            "/", "/v1", "/v1/", "/v2/listen", "/v1/listen/", "//v1/listen", "/v1//listen", "/V1/listen", "/v1/Listen", "/v1/listen?", "/v1/listen?x=1", "/v1/%6cisten",
            "/v1/names", "/v1/messages/", "/v1/messages/0", "/v1/messages/01", "/v1/messages/+1", "/v1/messages/-1", "/v1/messages/1.0", "/v1/messages/x",
            "/v1/messages/18446744073709551616", "/v1/messages/1/", "/v1/messages/1/other", "/v1/messages/1/files", "/v1/messages/1/files/0", "/v1/messages/1/files/4294967296",
            "/v1/messages/1/files/1/x", "/v1/messages/1/files/1/x/y", "/v1/messages/1/status?x", "/v1/../v1/listen", "*",
            "/v1/files/", "/v1/files/1", "/v1/files/0199A1B2-0000-7000-8000-00000000000a", "/v1/files/0199a1b2000070008000000000000000",
            "/v1/files/{0199a1b2-0000-7000-8000-00000000000a}", "/v1/files/urn:uuid:0199a1b2-0000-7000-8000-00000000000a",
            "/v1/files/0199a1b2-0000-7000-8000-00000000000a/", "/v1/files/0199a1b2-0000-7000-8000-00000000000a?x=1",
            "http://relay.test/v1/listen", "https://relay.test:8443/v1/listen", "relay:8443",
        ] {
            for method in ["GET", "POST", "PUT", "CONNECT", "OPTIONS"] {
                assert_eq!(of(method, other), Err(404), "{method} {other}");
            }
        }
        for (method, target) in [
            ("POST", "/v1/listen"), ("HEAD", "/v1/listen"), ("get", "/v1/listen"), ("GET", "/v1/present"), ("PUT", "/v1/messages"), ("DELETE", "/v1/messages/1"),
            ("GET", "/v1/messages"), ("GET", "/v1/messages?state=done"), ("GET", "/v1/messages/1/state"), ("POST", "/v1/messages/1/files/1"), ("POST", "/v1/messages/1"),
            ("PUT", "/v1/files"), ("PUT", "/v1/messages/1/files/1"),
        ] {
            assert!(matches!(of(method, target), Err(405 | 404)), "{method} {target}");
        }
        assert_eq!((of("PUT", "/v1/messages"), of("HEAD", "/v1/listen")), (Err(405), Err(405)));
        let upload = format!("/v1/files/{JTI}");
        assert_eq!(of("PUT", &upload), Ok(Route::Upload(JTI.parse().expect("an id"))));
        assert_eq!((of("GET", &upload), of("POST", &upload)), (Err(405), Err(405)));
        assert_eq!(of("GET", "/v1/messages/17/files/2"), Ok(Route::Download(17, 2)));
        assert_eq!(of("GET", "/v1/messages/18446744073709551615"), Ok(Route::Message(u64::MAX)));
        for query in [
            "", "state=", "state=waiting&", "state=waiting&after=", "state=waiting&after=x", "state=waiting&after=01", "after=1", "state=waiting&after=1&after=2",
            "x=1&state=waiting",
        ] {
            assert!(of("GET", &format!("/v1/messages?{query}")).is_err(), "{query}");
        }
    }

    /// Whatever has no route is told so before anything is asked of the work, and with nothing about the service.
    #[tokio::test(start_paused = true)]
    async fn what_does_not_exist_is_refused_before_the_token_is_read() {
        let rig = Rig::new();
        for (request, status) in [
            (get("/", &forged()), 404),
            ("GET /admin HTTP/1.1\r\n\r\n".into(), 404),
            (get("https://relay.test/v1/listen", &forged()), 404),
            (raw("CONNECT relay:443", &forged(), &[], ""), 404),
            (raw("OPTIONS *", &forged(), &[], ""), 404),
            (post("/v1/listen", &forged(), ""), 405),
            (raw("PUT /v1/messages", &forged(), &["content-length: 2"], "{}"), 405),
            (raw("TRACE /v1/listen", &forged(), &[], ""), 405),
            ("GET /v1/listen HTTP/1.0\r\nconnection: keep-alive\r\n\r\n".into(), 505),
        ] {
            let mut client = rig.connect().await;
            let reply = client.ask(&request).await;
            assert_eq!((reply.status, reply.body.as_str(), reply.header("content-length")), (status, "", Some("0")), "{request}");
            assert_eq!((reply.header("ai-env-msg"), reply.dated, reply.closes()), (Some("1"), true, true), "{request}");
            client.ended().await;
        }
        assert_eq!(rig.work.opened.load(Ordering::SeqCst), 0, "nobody was asked");
        assert!(rig.work.refused_now().is_empty() && rig.work.asked().is_empty());
        rig.all_gone().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_version_comes_before_the_token() {
        let rig = Rig::new();
        for version in ["", "ai-env-msg: 2\r\n", "ai-env-msg: 1\r\nai-env-msg: 1\r\n", "ai-env-msg: +1\r\n", "ai-env-msg: 1, 1\r\n"] {
            let mut client = rig.connect().await;
            let reply = client.ask(format!("GET /v1/listen HTTP/1.1\r\n{version}authorization: Bearer {}\r\n\r\n", forged())).await;
            assert_eq!((reply.status, reply.code(), reply.closes()), (422, Some(Code::BadRequest), true), "{version}");
            assert!(reply.body.contains("update ai-env"), "{}", reply.body);
            client.ended().await;
        }
        assert_eq!(rig.work.opened.load(Ordering::SeqCst), 0);
        assert_eq!(rig.work.refused_now(), vec![(None, Code::BadRequest); 5]);
    }

    /// A missing token, a broken one and a forged one get one answer, byte for byte, and it is the last on the connection.
    #[tokio::test(start_paused = true)]
    async fn one_answer_for_every_missing_or_forged_token() {
        let rig = Rig::new();
        let good = token_of("vm-1");
        let kid = test_mldsa_key(KEY).public_key().kid();
        let strange = {
            let input = token::signing_input(&test_mldsa_key(OTHER_KEY).public_key().kid(), &claims("vm-1")).expect("claims");
            token::assemble(&input, &test_mldsa_key(OTHER_KEY).sign(input.as_bytes()).expect("signs"))
        };
        assert!(!strange.contains(&kid));
        let line = |value: &str| format!("GET /v1/listen HTTP/1.1\r\nai-env-msg: 1\r\n{value}\r\n");
        let cases = [
            ("none", line(""), None),
            ("empty", line("authorization: \r\n"), None),
            ("the scheme alone", line("authorization: Bearer\r\n"), None),
            ("another scheme", line(&format!("authorization: Basic {good}\r\n")), None),
            ("no scheme", line(&format!("authorization: {good}\r\n")), None),
            ("two", line(&format!("authorization: Bearer {good}\r\nauthorization: Bearer {good}\r\n")), None),
            ("in the query's place", line("x-token: x\r\n"), None),
            ("no text", line("authorization: Bearer \u{e4}\u{f6}\r\n"), None),
            ("not a token", line("authorization: Bearer x.y.z\r\n"), None),
            ("a longer one", line(&format!("authorization: Bearer {good}A\r\n")), None),
            ("a key that nobody has", get("/v1/listen", &strange), None),
            ("another relay's", get("/v1/listen", &token_by(KEY, &Claims { aud: token::audience("relay-other"), ..claims("vm-1") })), Some("vm-1")),
            ("another issuer's", get("/v1/listen", &token_by(KEY, &Claims { iss: "pc".into(), ..claims("vm-1") })), Some("vm-1")),
            ("a file that never comes", raw(&format!("PUT /v1/files/{JTI}"), &forged(), &["content-length: 100000000"], ""), None),
            ("forged", get("/v1/listen", &forged()), None),
            ("with a body that never comes", raw("POST /v1/messages", &forged(), &["content-length: 393216"], ""), None),
            ("with a body too large", raw("POST /v1/messages", "", &["content-length: 99999999"], ""), None),
            ("in chunks", raw("POST /v1/messages", "", &["transfer-encoding: chunked"], ""), None),
        ];
        let mut one = None;
        for (what, request, name) in cases {
            tokio::time::advance(Duration::from_secs(2)).await;
            let mut client = rig.connect().await;
            let at = Instant::now();
            let reply = client.ask(&request).await;
            assert_eq!(at.elapsed(), Duration::ZERO, "{what}: it waits for nothing");
            assert_eq!((reply.status, reply.code(), reply.dated, reply.closes()), (401, Some(Code::TokenRefused), true, true), "{what}");
            assert_eq!(&reply, one.get_or_insert_with(|| reply.clone()), "{what}");
            assert_eq!(rig.work.refused_now(), [(name.map(String::from), Code::TokenRefused)], "{what}");
        }
        assert!(rig.work.asked().is_empty());
    }

    /// Their holders are no attackers: each hears what is wrong with its token, and the record has the name.
    #[tokio::test(start_paused = true)]
    async fn an_ended_a_revoked_and_a_replaced_token_are_told_so() {
        let revoked = RevokedEntry { jti: Some(JTI.replace("8000", "8001")), exp: Some(NOW + 1), kid: None };
        let rig = Rig::with(FaceLimits::default(), 3 * KIB * KIB, std::slice::from_ref(&revoked));
        let ended = Claims { iat: NOW - ai_env_messenger::limits::TOKEN_TTL_S, exp: NOW, ..claims("vm-1") };
        let taken_back = Claims { jti: revoked.jti.clone().expect("a jti"), ..claims("vm-1") };
        for (claims, code, by_the_face) in [
            (ended, Code::TokenEnded, true),
            (taken_back, Code::TokenRevoked, true),
            (claims("blocked"), Code::TokenRevoked, false),
            (claims("older"), Code::TokenReplaced, false),
        ] {
            let mut client = rig.connect().await;
            let reply = client.ask(get("/v1/listen", &token_by(KEY, &claims))).await;
            assert_eq!((reply.status, reply.code(), reply.closes()), (401, Some(code), true));
            client.ended().await;
            let told = if by_the_face { vec![(Some("vm-1".to_string()), code)] } else { vec![] };
            assert_eq!(rig.work.refused_now(), told, "the work knows its own refusals");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_messenger_that_is_off_or_has_no_keys_looks_at_no_token() {
        let rig = Rig::new();
        *rig.house.0.lock().unwrap() = None;
        for off in [true, false] {
            rig.work.off.store(off, Ordering::SeqCst);
            let mut client = rig.connect().await;
            let reply = client.ask(get("/v1/listen", &forged())).await;
            assert_eq!((reply.status, reply.code(), reply.closes()), (503, Some(Code::Off), true));
            assert_eq!(rig.work.refused_now(), if off { vec![] } else { vec![(None, Code::Off)] });
        }
    }

    /// A refusal of the work leaves the connection as it is, unless it is about the token. One that came before the work ends
    /// it, however good its token was: each request costs a signature check, and there is no other bound for those that a
    /// name's bucket refuses.
    #[tokio::test(start_paused = true)]
    async fn a_connection_outlives_the_works_refusals_alone() {
        let rig = Rig::new();
        let good = get("/v1/messages/1", &token_of("vm-1"));
        let mut client = rig.connect().await;
        assert_eq!(inside(&rig.face.door), (1, 1));
        rig.work.will_answer(Err(Refused { name: Some("lead".into()), until: Some(NOW + 9), ..no(Code::Paused) }));
        let paused = client.ask(post("/v1/messages", &token_of("vm-1"), "{}")).await;
        assert_eq!((paused.status, paused.closes()), (429, false));
        assert_eq!(paused.body, format!(r#"{{"error":{{"code":"paused","text":"a test's refusal","name":"lead","until":{}}}}}"#, NOW + 9));
        assert_eq!(inside(&rig.face.door), (1, 0));
        rig.work.will_answer(Err(no(Code::TokenReplaced)));
        assert!(client.ask(&good).await.closes(), "the work has a 401 too");
        client.ended().await;

        for (request, status) in [
            (get("/v1/messages/1", &token_of("hasty")), 429),
            (get("/v1/listen", &forged()), 401),
            ("GET /x HTTP/1.1\r\n\r\n".into(), 404),
            (raw("GET /v1/messages/1", &token_of("vm-1"), &["content-length: 2"], "{}"), 422),
        ] {
            let mut client = rig.connect().await;
            assert!(!client.ask(&good).await.closes());
            let opened = rig.work.opened.load(Ordering::SeqCst);
            // The two behind it are never looked at.
            client.say([request.as_str(), &good, &good].concat()).await;
            let refused = client.reply().await.expect("an answer");
            assert_eq!((refused.status, refused.closes()), (status, true));
            client.ended().await;
            assert_eq!(rig.work.opened.load(Ordering::SeqCst), opened + u32::from(status != 404), "{status}");
            tokio::time::advance(Duration::from_secs(2)).await;
        }

        let mut client = rig.connect().await;
        assert!(!client.ask(&good).await.closes());
        let unread = client.ask(raw("POST /v1/messages", &token_of("hasty"), &["content-length: 5"], "")).await;
        assert_eq!((unread.status, unread.closes()), (429, true));
        client.ended().await;
        // What was on its way is taken for one more second, so that no reset overtakes the answer; then the place is free.
        client.stream.get_mut().0.write_all(&[0; 200 * KIB]).await.expect("taken");
        assert_eq!(rig.face.counts(), (1, 0));
        tokio::time::sleep(Duration::from_millis(1_001)).await;
        rig.all_gone().await;

        // A name that is refused has shown no good token: it stays among the unproven to its end.
        let mut blocked = rig.connect().await;
        assert_eq!(blocked.ask(raw("POST /v1/messages", &token_of("blocked"), &["content-length: 5"], "")).await.status, 401);
        assert_eq!(inside(&rig.face.door), (1, 1));
    }

    /// One agent cannot take the places of the others: a name has four connections on a side. A connection is the name's whose
    /// token it showed last.
    #[tokio::test(start_paused = true)]
    async fn a_name_has_four_connections() {
        let rig = Rig::new();
        let of = |name: &str| get("/v1/messages/1", &token_of(name));
        let (_lines, next) = mpsc::channel(1);
        *rig.work.lines.lock().unwrap() = Some(next);
        let mut ears = rig.connect().await;
        ears.say(get("/v1/listen", &token_of("vm-1"))).await;
        assert_eq!(ears.head().await.map(|r| r.status), Some(200));
        let mut held = Vec::new();
        for _ in 1..4 {
            let mut client = rig.connect().await;
            assert_eq!(client.ask(of("vm-1")).await.status, 200);
            held.push(client);
        }
        rig.work.refused_now();
        let mut fifth = rig.connect().await;
        let busy = fifth.ask(of("vm-1")).await;
        assert_eq!((busy.status, busy.code(), busy.closes()), (429, Some(Code::Busy), true));
        assert_eq!(rig.work.refused_now(), [(Some("vm-1".into()), Code::Busy)]);
        fifth.ended().await;
        assert_eq!(held[0].ask(of("vm-1")).await.status, 200, "those that stand are not touched");
        assert_eq!(rig.connect().await.ask(of("vm-2")).await.status, 200);
        assert_eq!(Client::over(rig.dial(From::Inside, 64 * KIB).expect("admitted")).await.ask(of("vm-1")).await.status, 200, "the other side has its own");
        assert_eq!(held[0].ask(of("vm-2")).await.status, 200);
        assert_eq!(rig.connect().await.ask(of("vm-1")).await.status, 200, "vm-2 has that one now");
        drop(held.pop());
        tokio::time::sleep(Duration::from_millis(1)).await;
        let mut again = rig.connect().await;
        assert_eq!(again.ask(of("vm-1")).await.status, 200, "one is gone");
    }

    /// Twenty connections that finish the handshake, say nothing, and come again when they are cut: all the places without a
    /// token are theirs, and still an agent of the same side gets in each time.
    #[tokio::test(start_paused = true)]
    async fn connections_without_a_token_keep_nobody_out() {
        for (from, unproven) in [(From::Bastion, 12), (From::Inside, 4)] {
            let rig = Arc::new(Rig::new());
            let mut work = JoinSet::new();
            for _ in 0..20 {
                let rig = Arc::clone(&rig);
                work.spawn(async move {
                    loop {
                        if let Some(io) = rig.dial(from, 64 * KIB) {
                            if let Ok(mut client) = Client::try_over(io).await {
                                while client.more().await {}
                            }
                        }
                        // Together with the agent a little less than the MicroVMs' bucket gives.
                        tokio::time::sleep(Duration::from_millis(5_100)).await;
                    }
                });
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(inside(&rig.face.door), (unproven, unproven));
            for n in 0..100 {
                let mut client = Client::over(rig.dial(from, 64 * KIB).unwrap_or_else(|| panic!("refused after {n} s"))).await;
                assert_eq!(client.ask(get("/v1/messages/1", &token_of("vm-1"))).await.status, 200, "after {n} s");
                assert!(inside(&rig.face.door).1 <= unproven);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            assert!(rig.work.crowded_now().iter().all(|crowded| *crowded == from));
            work.shutdown().await;
        }
    }

    /// The table may be slow: what a name holds meanwhile counts as well, or one agent could take all the places of its side.
    #[tokio::test(start_paused = true)]
    async fn a_name_has_four_connections_while_its_token_is_looked_up_too() {
        for from in [From::Bastion, From::Inside] {
            let rig = Rig::new();
            *rig.work.admits_in.lock().unwrap() = Duration::from_secs(60);
            let (began, ask) = (Instant::now(), |name: &str| get("/v1/messages/1", &token_of(name)));
            let mut held = Vec::new();
            for _ in 0..4 {
                let mut client = Client::over(rig.dial(from, 64 * KIB).expect("a place")).await;
                client.say(ask("vm-1")).await;
                held.push(client);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            for _ in 0..20 {
                let mut more = Client::over(rig.dial(from, 64 * KIB).expect("a place")).await;
                let busy = more.ask(ask("vm-1")).await;
                assert_eq!((busy.status, busy.code(), busy.closes()), (429, Some(Code::Busy), true), "{from:?}");
                more.ended().await;
            }
            assert!(began.elapsed() < Duration::from_secs(1), "the table was not asked for these");
            assert_eq!(inside(&rig.face.door), (4, 0), "{from:?}");
            let mut other = Client::over(rig.dial(from, 64 * KIB).expect("a place")).await;
            assert_eq!(other.ask(ask("vm-2")).await.status, 200, "{from:?}");
            for client in &mut held {
                assert_eq!(client.reply().await.map(|reply| reply.status), Some(200), "{from:?}");
            }
        }
    }

    /// What the table refuses takes no place of its name.
    #[tokio::test(start_paused = true)]
    async fn a_token_that_is_refused_gives_its_names_place_back() {
        let door = Door::new(callers(), FaceLimits::default());
        let slots: Vec<Slot> = (0..5).map(|_| door.enter(From::Bastion, Instant::now()).expect("a place")).collect();
        assert!(slots[..4].iter().all(|slot| slot.hold("a")) && !slots[4].hold("a") && !slots[4].prove("a"));
        slots[0].release();
        assert!(slots[4].hold("a") && slots[4].prove("a") && !slots[0].hold("a"));
        // One that shows another name's token is both names' until the table has spoken.
        assert!(slots[4].hold("b") && !slots[0].hold("a"));
        slots[4].release();
        assert!(!slots[0].hold("a") && slots[4].prove("b") && slots[0].hold("a"));
    }

    /// While the table is asked about a token, nobody gets the place of its connection.
    #[tokio::test(start_paused = true)]
    async fn a_connection_whose_token_is_looked_up_keeps_its_place() {
        let rig = Rig::new();
        *rig.work.admits_in.lock().unwrap() = Duration::from_secs(1);
        let mut client = rig.connect().await;
        client.say(get("/v1/messages/1", &token_of("vm-1"))).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(inside(&rig.face.door), (1, 0));
        let _held: Vec<_> = (0..30).map(|_| rig.dial(From::Bastion, KIB).expect("a place")).collect();
        assert_eq!(client.reply().await.map(|reply| reply.status), Some(200));
    }

    /// Not only its place goes: the connection ends at that moment, or there would be more of them than the door counts.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_gives_its_place_away_ends_at_once() {
        let mut limits = FaceLimits::default();
        limits.bastion.unproven = 1;
        let rig = Rig::with(limits, 3 * KIB * KIB, &[]);
        let mut first = rig.connect().await;
        let mut half = rig.dial(From::Bastion, 64 * KIB).expect("admitted");
        let at = Instant::now();
        first.ended().await;
        let _last = rig.dial(From::Bastion, 64 * KIB).expect("admitted");
        assert_eq!(half.read(&mut [0; 9]).await.expect("the end"), 0, "in the middle of its handshake");
        assert_eq!((at.elapsed(), rig.face.counts()), (Duration::ZERO, (1, 0)));
        assert_eq!(rig.work.crowded_now(), [From::Bastion; 2]);
        assert!(rig.work.refused_now().is_empty(), "the status counts them, and no line of the log");
    }

    /// The body: its length, its place, and the time for both.
    #[tokio::test(start_paused = true)]
    async fn a_body_has_a_length_and_a_place_of_three_times_that() {
        let rig = Rig::new();
        let token = token_of("vm-1");
        let of = |route: &str, headers: &[&str], body: &str| raw(route, &token, headers, body);
        for (what, request, code) in [
            ("no length", of("POST /v1/messages", &[], ""), Code::BadRequest),
            ("a length of 0", of("POST /v1/present", &["content-length: 0"], ""), Code::BadRequest),
            ("chunks", of("POST /v1/messages", &["transfer-encoding: chunked"], "2\r\n{}\r\n0\r\n\r\n"), Code::BadRequest),
            ("chunks and a length", of("POST /v1/messages", &["content-length: 2", "transfer-encoding: chunked"], "2\r\n{}\r\n0\r\n\r\n"), Code::BadRequest),
            ("one byte too many", of("POST /v1/messages", &["content-length: 393217"], ""), Code::TooLarge),
            ("a length beyond every number of ours", of("POST /v1/messages", &["content-length: 18446744073709551000"], ""), Code::TooLarge),
            ("a GET with a body", of("GET /v1/messages/1", &["content-length: 2"], "{}"), Code::BadRequest),
            ("a GET with chunks", of("GET /v1/listen", &["transfer-encoding: chunked"], "0\r\n\r\n"), Code::BadRequest),
            ("a download with a body", of("GET /v1/messages/1/files/1", &["content-length: 2"], "{}"), Code::BadRequest),
            ("an upload without a length", of(&format!("PUT /v1/files/{JTI}"), &[], ""), Code::BadRequest),
            ("an upload of nothing", of(&format!("PUT /v1/files/{JTI}"), &["content-length: 0"], ""), Code::BadRequest),
            ("an upload in chunks", of(&format!("PUT /v1/files/{JTI}"), &["transfer-encoding: chunked"], "2\r\n{}\r\n0\r\n\r\n"), Code::BadRequest),
            ("an upload beyond every number of ours", of(&format!("PUT /v1/files/{JTI}"), &["content-length: 1000000001"], ""), Code::TooLarge),
        ] {
            let mut client = rig.connect().await;
            let reply = client.ask(&request).await;
            assert_eq!((reply.status, reply.code()), (code.status(), Some(code)), "{what}");
            assert_eq!(rig.work.refused_now(), [(Some("vm-1".into()), code)], "{what}");
            tokio::time::advance(Duration::from_secs(2)).await;
        }
        assert!(rig.work.asked().is_empty());

        // The largest body has its place while its answer is made, and no longer.
        *rig.work.slow.lock().unwrap() = Duration::from_secs(1);
        let free = rig.room.free();
        let mut client = rig.connect().await;
        client.say(of("POST /v1/messages", &["content-length: 393216"], "")).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(rig.room.free(), free - 3 * BODY_MAX, "before a byte of it came");
        client.say("x".repeat(BODY_MAX)).await;
        let reply = client.reply().await.expect("an answer");
        assert_eq!((reply.status, reply.closes()), (200, false));
        assert_eq!(rig.work.asked()[0].2.len(), BODY_MAX);
        assert_eq!(rig.room.free(), free);

        // No place within 5 s: busy, and the body is never asked for.
        let all = rig.room.take(free, Duration::ZERO).await.expect("the whole room");
        let at = Instant::now();
        let mut waits = rig.connect().await;
        let reply = waits.ask(of("POST /v1/messages", &["content-length: 100000", "expect: 100-continue"], "")).await;
        assert_eq!((reply.status, reply.code(), reply.closes()), (429, Some(Code::Busy), true));
        assert_eq!(at.elapsed().as_secs(), 5);
        // What needs no body needs no place.
        let mut client = rig.connect().await;
        assert_eq!(client.ask(get("/v1/messages/1", &token)).await.status, 200);
        assert_eq!(rig.work.asked().len(), 1);
        // A place that comes in time is taken.
        client.say(of("POST /v1/messages", &["content-length: 2"], "{}")).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(rig.work.asked().is_empty());
        drop(all);
        assert_eq!(client.reply().await.map(|r| r.status), Some(200));
    }

    /// A client that waits for leave to send its body gets it with the place, and never with a refusal.
    #[tokio::test(start_paused = true)]
    async fn a_body_is_called_for_when_its_place_is_there() {
        let rig = Rig::new();
        let head = |token: &str| raw("POST /v1/messages", token, &["content-length: 4", "expect: 100-continue"], "");
        let mut client = rig.connect().await;
        client.say(head(&token_of("vm-1"))).await;
        assert_eq!(client.until(b"\r\n\r\n").await.as_deref(), Some("HTTP/1.1 100 Continue\r\n\r\n"));
        assert!(rig.work.asked().is_empty());
        assert_eq!(client.ask("[17]").await.status, 200);
        assert_eq!(rig.work.asked(), [("vm-1".into(), Route::Send, b"[17]".to_vec())]);
        for (token, status) in [(forged(), 401), (token_of("blocked"), 401), (token_of("hasty"), 429)] {
            assert_eq!(rig.connect().await.ask(head(&token)).await.status, status, "the first word is the last");
        }
    }

    /// Each stage has its time, and what comes in small pieces has no more of it.
    #[tokio::test(start_paused = true)]
    async fn a_handshake_has_3_seconds_a_head_5_and_a_body_20() {
        let rig = Rig::new();
        let token = token_of("vm-1");
        let at = Instant::now();
        let mut silent = rig.dial(From::Inside, 64 * KIB).expect("admitted");
        assert_eq!(silent.read(&mut [0; 9]).await.expect("the end"), 0);
        assert_eq!(at.elapsed().as_secs(), 3, "no handshake");

        let mut client = rig.connect().await;
        let at = Instant::now();
        client.ended().await;
        assert_eq!(at.elapsed().as_secs(), 5, "nothing after the handshake");

        let mut client = rig.connect().await;
        let at = Instant::now();
        for byte in get("/v1/listen", &token).as_bytes().chunks(1).take(100) {
            if client.stream.write_all(byte).await.is_err() || client.stream.flush().await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            if rig.face.counts().0 == 0 {
                break;
            }
        }
        assert_eq!(at.elapsed().as_secs(), 5, "a head byte by byte");

        // A second request has its time from the answer before.
        let mut client = rig.connect().await;
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(4_900)).await;
            assert_eq!(client.ask(get("/v1/messages/1", &token)).await.status, 200);
        }
        let at = Instant::now();
        client.ended().await;
        assert_eq!(at.elapsed().as_secs(), 5, "nothing after the last answer");

        let mut client = rig.connect().await;
        let at = Instant::now();
        client.say(raw("POST /v1/messages", &token, &["content-length: 30"], "")).await;
        for _ in 0..19 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            client.say("x").await;
        }
        let reply = client.reply().await.expect("an answer");
        assert_eq!((reply.code(), reply.closes(), at.elapsed().as_secs()), (Some(Code::Busy), true, 20), "a body byte by byte");
        client.ended().await;
        drop(client);
        rig.all_gone().await;
    }

    /// Whether it goes while its body is read, while its answer is made or while it listens: what was done for it is
    /// dropped at once, and its place and its connection are free.
    #[tokio::test(start_paused = true)]
    async fn a_caller_that_goes_away_frees_everything_at_once() {
        let rig = Rig::new();
        let token = token_of("vm-1");
        let mut client = rig.connect().await;
        client.say(raw("POST /v1/messages", &token, &["content-length: 100000"], "[")).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(rig.room.free(), 3 * KIB * KIB - 300_000usize.div_ceil(KIB) * KIB);
        drop(client);
        rig.all_gone().await;
        assert!(rig.work.asked().is_empty() && rig.work.refused_now().is_empty());

        *rig.work.slow.lock().unwrap() = Duration::from_secs(600);
        for (request, asked) in [(post("/v1/messages", &token, "{}"), Route::Send), (get("/v1/messages/1", &token), Route::Message(1))] {
            let mut client = rig.connect().await;
            client.say(request).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(rig.work.asked()[0].1, asked);
            let before = rig.work.dropped();
            drop(client);
            rig.all_gone().await;
            assert_eq!(rig.work.dropped(), before + 1, "the work was dropped with it");
        }

        let (lines, next) = mpsc::channel(4);
        *rig.work.lines.lock().unwrap() = Some(next);
        let mut client = rig.connect().await;
        client.say(get("/v1/listen", &token)).await;
        assert_eq!(client.head().await.map(|r| r.status), Some(200));
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(rig.face.counts(), (1, 1));
        // It closes its side only, and that is enough.
        client.stream.shutdown().await.expect("closed");
        rig.all_gone().await;
        assert!(lines.is_closed());
        assert_eq!(rig.work.dropped(), 3);
    }

    /// What is strange in a head is refused, or means nothing; none of it makes two requests of one.
    #[tokio::test(start_paused = true)]
    async fn strange_requests_do_no_harm() {
        let rig = Rig::new();
        let token = token_of("vm-1");
        let good = get("/v1/messages/1", &token);
        // hyper's own refusals, of what is no HTTP request: no version header, everything else is there.
        for (what, request, status) in [
            ("no HTTP", "hello\r\n\r\n".to_string(), 400),
            ("two lengths", raw("POST /v1/messages", &token, &["content-length: 2", "content-length: 3"], "{}"), 400),
            ("a list of lengths", raw("POST /v1/messages", &token, &["content-length: 2, 2"], "{}"), 400),
            ("a length with a sign", raw("POST /v1/messages", &token, &["content-length: +2"], "{}"), 400),
            ("chunks that are not last", raw("POST /v1/messages", &token, &["transfer-encoding: chunked, gzip"], ""), 400),
            ("a header of two lines", raw("GET /v1/messages/1", &token, &["x-a: 1", " 2"], ""), 400),
            ("a blank before the colon", raw("GET /v1/messages/1", &token, &["content-length : 2"], ""), 400),
            ("a zero byte", raw("GET /v1/messages/1", &token, &["x-a: \0"], ""), 400),
            ("a blank in the target", raw("GET /v1/messages /1", &token, &[], ""), 400),
            ("a head too long", raw("GET /v1/messages/1", &token, &[&format!("x-a: {}", "a".repeat(17_000))], ""), 431),
            ("too many headers", raw("GET /v1/messages/1", &token, &["x-a: 1"; 101], ""), 431),
        ] {
            tokio::time::advance(Duration::from_secs(2)).await;
            let mut client = rig.connect().await;
            // Another request right behind it is never looked at.
            client.say(format!("{request}{good}")).await;
            let reply = client.reply().await.expect(what);
            assert_eq!((reply.status, reply.body.as_str(), reply.dated, reply.closes(), reply.header("ai-env-msg")), (status, "", true, true, None), "{what}");
            client.ended().await;
        }
        let mut client = rig.connect().await;
        client.say("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
        client.ended().await;
        assert!(rig.work.asked().is_empty() && rig.work.refused_now().is_empty());

        // What means nothing here changes nothing.
        let mut client = rig.connect().await;
        for headers in [
            &["connection: upgrade", "upgrade: websocket"][..],
            &["connection: upgrade, http2-settings", "upgrade: h2c", "http2-settings: AAMAAABkAAQAAP__"],
            &["expect: 100-continue"],
            &["expect: the unexpected"],
            &["host: a", "host: b"],
            &["content-length: 0", "content-length: 0"],
            &["te: trailers", "trailer: authorization"],
            &["x-forwarded-for: 127.0.0.1"],
        ] {
            let reply = client.ask(raw("GET /v1/messages/1", &token, headers, "")).await;
            assert_eq!((reply.status, reply.closes()), (200, false), "{headers:?}");
            assert_eq!(rig.work.asked().len(), 1, "{headers:?}");
        }
        // The same length twice is one length.
        assert_eq!(client.ask(raw("POST /v1/messages", &token, &["content-length: 2", "content-length: 2"], "{}")).await.status, 200);
        assert_eq!(rig.work.asked()[0].2, b"{}");

        // Requests without a pause: one after the other, each answered once.
        client.say([get("/v1/messages/1", &token), post("/v1/messages", &token, "[2]"), get("/v1/messages/3", &token)].concat()).await;
        for _ in 0..3 {
            assert_eq!(client.reply().await.map(|r| r.status), Some(200));
        }
        assert_eq!(rig.work.asked().iter().map(|a| a.1).collect::<Vec<_>>(), [Route::Message(1), Route::Send, Route::Message(3)]);
        // None is looked at after one that ended the connection: a connection has one try for a token.
        client.say([get("/v1/messages/1", &forged()), good].concat()).await;
        assert_eq!(client.reply().await.map(|r| r.status), Some(401));
        client.ended().await;
        assert!(rig.work.asked().is_empty());
        rig.all_gone().await;
    }

    fn line(text: &str) -> Held {
        format!("{text}\n").into_bytes().into()
    }

    /// Lines go out one at a time: the next is asked for when the last one has left, and its place is free by then.
    #[tokio::test(start_paused = true)]
    async fn a_listener_gets_line_after_line_until_the_last() {
        let rig = Rig::new();
        let (lines, next) = mpsc::channel(4);
        *rig.work.lines.lock().unwrap() = Some(next);
        let mut client = rig.connect_with(4 * KIB).await;
        client.say(get("/v1/listen", &token_of("vm-1"))).await;
        let head = client.head().await.expect("an answer");
        assert_eq!((head.status, head.header("content-type"), head.header("ai-env-msg")), (200, Some("application/x-ndjson"), Some("1")));
        assert_eq!((head.header("transfer-encoding"), head.header("content-length"), head.dated, head.closes()), (Some("chunked"), None, true, true));
        for text in ["{\"ev\":\"hello\"}", "{\"ev\":\"tick\"}"] {
            tokio::time::sleep(Duration::from_secs(20)).await;
            lines.send(line(text)).await.expect("it listens");
            let at = Instant::now();
            assert_eq!(client.chunk().await, Some(format!("{text}\n")));
            assert_eq!(at.elapsed(), Duration::ZERO, "a line is pushed at once");
        }
        let asked = || rig.work.lines_asked.load(Ordering::SeqCst);
        assert_eq!((asked(), rig.face.counts()), (3, (1, 1)));

        // A long line that its reader does not take: the one behind it waits where it is.
        let free = rig.room.free();
        let long = "x".repeat(100 * KIB);
        let place = rig.room.take(101 * KIB, Duration::ZERO).await;
        lines.send(Held { place, ..line(&long) }).await.expect("it listens");
        lines.send(line("behind")).await.expect("it listens");
        tokio::time::sleep(Duration::from_secs(50)).await;
        assert_eq!((asked(), rig.room.free()), (3, free - 101 * KIB));
        assert_eq!(client.chunk().await.map(|l| l.len()), Some(long.len() + 1));
        assert_eq!(client.chunk().await.as_deref(), Some("behind\n"));
        assert_eq!((asked(), rig.room.free()), (5, free));

        drop(lines);
        assert_eq!(client.chunk().await.as_deref(), Some(""), "the last chunk");
        client.ended().await;
        rig.all_gone().await;
        assert_eq!(rig.work.dropped(), 0, "it came to its end");

        // No lines for this one: the refusal of the work.
        let mut client = rig.connect().await;
        let refused = client.ask(get("/v1/listen", &token_of("vm-1"))).await;
        assert_eq!((refused.code(), refused.closes()), (Some(Code::Busy), false));
    }

    /// 60 s without a byte taken, be it lines or an ordinary answer; a slow reader that takes some has all the time it
    /// needs, also beyond the time of a head.
    #[tokio::test(start_paused = true)]
    async fn a_reader_that_takes_nothing_is_cut() {
        let rig = Rig::new();
        let long = "x".repeat(60 * KIB);
        for listens in [true, false] {
            for slow in [false, true] {
                let (lines, next) = mpsc::channel(4);
                *rig.work.lines.lock().unwrap() = Some(next);
                let place = rig.room.take(60 * KIB + 1, Duration::ZERO).await;
                let answer = Held { place, ..line(&long) };
                if listens {
                    lines.send(answer).await.expect("room for it");
                } else {
                    rig.work.will_answer(Ok(answer));
                }
                let mut client = rig.connect_with(KIB).await;
                client.say(get(if listens { "/v1/listen" } else { "/v1/messages/1" }, &token_of("vm-1"))).await;
                let at = Instant::now();
                if slow {
                    let mut got = 0;
                    while got < long.len() {
                        // Below 60 s also where one read of the socket brought two records.
                        tokio::time::sleep(Duration::from_secs(25)).await;
                        let before = client.rest.len();
                        assert!(client.more().await, "cut after {:?} with {got} bytes", at.elapsed());
                        got += client.rest.len() - before;
                    }
                    assert!(at.elapsed().as_secs() > 180);
                } else {
                    tokio::time::sleep(Duration::from_millis(59_900)).await;
                    assert_eq!(rig.face.counts().0, 1, "listens: {listens}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    rig.all_gone().await;
                }
                drop((client, lines));
                rig.all_gone().await;
            }
        }
    }

    /// No new request after a stop, and what runs may end.
    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_what_waits_and_lets_a_running_request_end() {
        let rig = Rig::new();
        let token = token_of("vm-1");
        *rig.work.slow.lock().unwrap() = Duration::from_secs(2);
        let (mut new, mut late, mut idle, mut running) = (rig.connect().await, rig.connect().await, rig.connect().await, rig.connect().await);
        let mut handshake = rig.dial(From::Inside, 64 * KIB).expect("admitted");
        assert_eq!(idle.ask(get("/v1/messages/1", &token)).await.status, 200);
        running.say([get("/v1/messages/2", &token), get("/v1/messages/3", &token)].concat()).await;
        let half = get("/v1/messages/4", &token);
        late.say(&half[..100]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        rig.stop.cancel();
        let at = Instant::now();
        assert_eq!(handshake.read(&mut [0; 9]).await.expect("the end"), 0);
        new.ended().await;
        idle.ended().await;
        let late = late.ask(&half[100..]).await;
        assert_eq!((late.status, late.code(), late.closes(), at.elapsed()), (503, Some(Code::Off), true, Duration::ZERO));
        let last = running.reply().await.expect("an answer");
        assert_eq!((last.status, last.closes(), at.elapsed().as_secs()), (200, true, 1));
        running.ended().await;
        assert_eq!(rig.work.asked().iter().map(|a| a.1).collect::<Vec<_>>(), [Route::Message(1), Route::Message(2)]);
        rig.all_gone().await;
    }

    /// Connections of all, and the unproven.
    fn inside(door: &Door) -> (usize, usize) {
        let inside = door.inside();
        (inside.conns.len(), inside.conns.values().filter(|conn| conn.is_unproven()).count())
    }

    /// All of a side's, those without a token, and that the oldest of these goes for a new one.
    #[tokio::test(start_paused = true)]
    async fn the_door_counts_each_sides_connections_and_the_unproven() {
        let door = Door::new(callers(), FaceLimits::default());
        for (from, conns, unproven) in [(From::Bastion, 52, 12), (From::Inside, 12, 4)] {
            let enter = || door.enter(from, Instant::now());
            let count = |unproven: bool| door.inside().of(from).filter(|(_, conn)| !unproven || conn.is_unproven()).count();
            let mut slots: Vec<Slot> = (0..unproven).map(|_| enter().expect("a place")).collect();
            assert!(slots.iter().all(|slot| !slot.pushed && !slot.cut.is_cancelled()));
            assert!(slots[1].prove("a") && slots[1].prove("a"));
            slots.push(enter().expect("a place"));
            assert_eq!((count(false), count(true)), (unproven + 1, unproven));
            // Now the oldest without a token goes for the next one.
            let new = enter().expect("a place");
            assert!(new.pushed && slots[0].cut.is_cancelled() && slots[1..].iter().all(|slot| !slot.cut.is_cancelled()));
            assert!(!slots[0].prove("b"), "its place is gone");
            assert_eq!((count(false), count(true)), (unproven + 1, unproven));
            slots.push(new);
            slots.remove(0);
            assert_eq!(count(false), unproven + 1, "one that was cut is not taken off twice");

            // Good ones take all places, and nobody comes in for them.
            for (n, slot) in slots.iter().enumerate() {
                assert!(slot.prove(&n.to_string()));
            }
            while count(false) < conns {
                let slot = enter().expect("a place");
                assert!(slot.prove(&slots.len().to_string()));
                slots.push(slot);
            }
            assert!(enter().is_none(), "no good one goes for a new one");
            drop(slots.pop());
            let (new, newer) = (enter().expect("a place"), enter().expect("that of the one without a token"));
            assert!(new.cut.is_cancelled() && !newer.cut.is_cancelled());
            assert_eq!((count(false), count(true)), (conns, 1));
            drop((slots, new, newer));
            assert_eq!(count(false), 0);
        }
        assert_eq!(CONNS, 64);
    }

    /// The places of those without a token are each side's own too.
    #[tokio::test(start_paused = true)]
    async fn the_unproven_of_one_side_push_nobody_of_the_other() {
        for (full, other) in [(From::Inside, From::Bastion), (From::Bastion, From::Inside)] {
            let door = Door::new(callers(), FaceLimits::default());
            let slots = |from| (0..door.limits.of(from).unproven).map(|_| door.enter(from, Instant::now()).expect("a place")).collect::<Vec<_>>();
            let (held, new) = (slots(full), slots(other));
            assert!(held.iter().chain(&new).all(|slot| !slot.pushed && !slot.cut.is_cancelled()), "{full:?}");
        }
    }

    /// Whatever stands on one side, the other has all of its places: for good connections, for new ones, and in its bucket.
    #[tokio::test(start_paused = true)]
    async fn neither_side_can_take_the_others_places() {
        for (full, other, conns, others) in [(From::Inside, From::Bastion, 12, 52), (From::Bastion, From::Inside, 52, 12)] {
            let rig = Rig::new();
            let mut held = Vec::new();
            for n in 0..conns {
                let mut client = Client::over(rig.dial(full, 64 * KIB).expect("a place")).await;
                assert_eq!(client.ask(get("/v1/messages/1", &token_of(&format!("vm-{n}")))).await.status, 200);
                held.push(client);
            }
            assert!(rig.dial(full, KIB).is_none(), "{full:?} is full");
            // And its bucket is empty.
            while rig.face.door.inside().bucket(full).take(Instant::now()) {}
            let mut client = Client::over(rig.dial(other, 64 * KIB).expect("a place")).await;
            assert_eq!(client.ask(get("/v1/messages/1", &token_of("vm-1"))).await.status, 200, "{other:?} gets in");
            held.push(client);
            let more: Vec<Slot> = (1..others).map(|n| rig.face.admit(ip(other)).filter(|slot| slot.prove(&n.to_string())).expect("a place")).collect();
            assert!(rig.face.admit(ip(other)).is_none());
            assert_eq!(rig.face.counts().0, conns + others);
            assert_eq!((rig.work.crowded_now(), rig.work.refused_now()), (vec![full, other], vec![(None, Code::Busy); 2]));
            assert!(more.iter().all(|slot| !slot.cut.is_cancelled()));
            for (n, client) in held.iter_mut().enumerate() {
                assert_eq!(client.ask(get("/v1/messages/1", &token_of(&format!("vm-{n}")))).await.status, 200, "none was cut");
            }
        }
    }

    /// 200 at once and then 20 a second for the bastion, 60 and then 5 for the MicroVMs. A connection that the counts refuse
    /// costs nothing of it.
    #[tokio::test(start_paused = true)]
    async fn each_side_has_a_bucket_for_new_connections() {
        for (from, conns, burst, per_second) in [(From::Bastion, 52, 200, 20), (From::Inside, 12, 60, 5)] {
            let door = Door::new(callers(), FaceLimits::default());
            let come = |tries: u32| (0..tries).filter(|_| door.enter(from, Instant::now()).is_some()).count();
            let full: Vec<Slot> = (0..conns).map(|n: u32| door.enter(from, Instant::now()).filter(|slot| slot.prove(&n.to_string())).expect("a place")).collect();
            assert_eq!(come(1_000), 0);
            drop(full);
            assert_eq!(come(1_000), burst - conns as usize, "{from:?}");
            for seconds in [1, 3] {
                tokio::time::advance(Duration::from_secs(seconds)).await;
                assert_eq!(come(1_000), per_second * seconds as usize, "{from:?}");
            }
        }
    }

    /// A side's last places are for requests: 40 names of the bastion's listen, 4 of the MicroVMs', each as often as it comes.
    #[tokio::test(start_paused = true)]
    async fn a_sides_last_places_are_not_for_listeners() {
        let rig = Rig::new();
        let mut held = Vec::new();
        for (from, most) in [(From::Bastion, 40), (From::Inside, 4)] {
            for (n, status) in (0..most).map(|n| (n, 200)).chain([(most, 429), (most - 1, 200)]) {
                let (lines, next) = mpsc::channel(1);
                *rig.work.lines.lock().unwrap() = Some(next);
                let mut ears = Client::over(rig.dial(from, 64 * KIB).expect("admitted")).await;
                ears.say(get("/v1/listen", &token_of(&format!("vm-{n}")))).await;
                assert_eq!(ears.head().await.map(|r| r.status), Some(status), "vm-{n} of {from:?}");
                held.push((ears, lines));
            }
            assert_eq!(rig.work.refused_now(), [(Some(format!("vm-{most}")), Code::Busy)]);
            let mut client = Client::over(rig.dial(from, 64 * KIB).expect("admitted")).await;
            assert_eq!(client.ask(get("/v1/messages/1", &token_of("vm-99"))).await.status, 200, "a request goes through");
        }
    }

    /// Whoever forges tokens behind an address that others share shuts out none of them, on neither side, however long he
    /// goes on.
    #[tokio::test(start_paused = true)]
    async fn forged_tokens_shut_nobody_out() {
        for from in [From::Bastion, From::Inside] {
            let rig = Rig::new();
            for n in 0..100 {
                let mut client = Client::over(rig.dial(from, 64 * KIB).unwrap_or_else(|| panic!("{n}"))).await;
                let reply = client.ask(get("/v1/listen", &forged())).await;
                assert_eq!((reply.status, reply.closes()), (401, true));
                client.ended().await;
                assert_eq!(rig.work.refused_from(), [from]);
                let mut good = Client::over(rig.dial(from, 64 * KIB).unwrap_or_else(|| panic!("after {n}"))).await;
                assert_eq!(good.ask(get("/v1/messages/1", &token_of("vm-1"))).await.status, 200, "after {n}");
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            assert!(rig.work.crowded_now().is_empty());
        }
    }

    /// Who is neither is closed before a byte was read of him, takes no place, and the messenger hears nothing of him.
    #[tokio::test(start_paused = true)]
    async fn a_stranger_gets_no_place() {
        let rig = Rig::new();
        for stranger in ["127.0.0.2", "::2", "192.0.2.1", "2001:db8::1"] {
            assert!(rig.face.admit(stranger.parse().expect("an address")).is_none(), "{stranger}");
        }
        // As a socket for both families gives them.
        assert!(rig.face.admit("::ffff:192.0.2.1".parse().expect("an address")).is_none());
        assert_eq!(rig.face.admit("::ffff:127.0.0.1".parse().expect("an address")).map(|slot| slot.from), Some(From::Inside));
        assert!(rig.work.crowded_now().is_empty() && rig.work.refused_now().is_empty());
        assert_eq!(rig.face.counts(), (0, 0));
    }

    /// The bytes of an upload reach the work as they come, with nothing of them kept here, and the connection goes on after it.
    #[tokio::test(start_paused = true)]
    async fn a_file_comes_in_piece_by_piece() {
        let rig = Rig::new();
        let (token, bytes) = (token_of("vm-1"), "x".repeat(300_000));
        let put = |len: usize| raw(&format!("PUT /v1/files/{JTI}"), &token, &[&format!("content-length: {len}"), "expect: 100-continue"], "");
        let free = rig.room.free();
        let mut client = rig.connect().await;
        client.say(put(bytes.len())).await;
        assert_eq!(client.until(b"\r\n\r\n").await.as_deref(), Some("HTTP/1.1 100 Continue\r\n\r\n"));
        for part in bytes.as_bytes().chunks(100_000) {
            // Longer than a body of another kind may take.
            tokio::time::sleep(Duration::from_secs(25)).await;
            client.say(part).await;
            assert_eq!(rig.room.free(), free);
        }
        let reply = client.reply().await.expect("an answer");
        assert_eq!((reply.status, reply.closes()), (200, false));
        assert_eq!(rig.work.asked(), [("vm-1".into(), Route::Upload(JTI.parse().expect("an id")), bytes.clone().into_bytes())]);
        assert_eq!(client.ask(get("/v1/messages/1", &token)).await.status, 200);
        rig.work.asked();

        // One that is refused in its middle: the caller, who still sends, hears why, and it is the last answer.
        *rig.work.takes.lock().unwrap() = Some(100_000);
        client.say(put(bytes.len())).await;
        client.until(b"\r\n\r\n").await.expect("the word to go on");
        client.say(&bytes[..200_000]).await;
        let refused = client.reply().await.expect("an answer");
        assert_eq!((refused.status, refused.code(), refused.closes()), (422, Some(Code::SecretFound), true));
        client.say(&bytes[200_000..]).await;
        drop(client);

        // One whose caller goes away in its middle is dropped.
        *rig.work.takes.lock().unwrap() = None;
        rig.work.asked();
        let mut client = rig.connect().await;
        client.say(put(bytes.len())).await;
        client.until(b"\r\n\r\n").await.expect("the word to go on");
        client.say(&bytes[..200_000]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(client);
        tokio::time::sleep(LINGER).await;
        rig.all_gone().await;
        assert_eq!(rig.work.asked().len() + rig.work.dropped() as usize, 1);
    }

    /// A file goes out as it is, with what it is before it, and what has left is counted when it has left.
    #[tokio::test(start_paused = true)]
    async fn a_file_goes_out_piece_by_piece() {
        let rig = Rig::new();
        let ask = get("/v1/messages/17/files/1", &token_of("vm-1"));
        let mut client = rig.connect_with(4 * KIB).await;
        let (out, moved, mut gone) = rig.work.will_give(200_000);
        client.say(&ask).await;
        let head = client.head().await.expect("an answer");
        assert_eq!((head.status, head.header("content-length"), head.header("content-type")), (200, Some("200000"), Some("application/octet-stream")));
        assert_eq!(head.header(WHAT.0), Some(WHAT.1));
        assert_eq!((head.closes(), rig.work.asked()), (false, vec![("vm-1".into(), Route::Download(17, 1), vec![])]));
        out.send(Bytes::from(vec![7; 100_000])).await.expect("taken");
        out.send(Bytes::from(vec![8; 100_000])).await.expect("taken");
        // Its reader takes nothing: what waits behind the connection's own buffers has not left.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(moved.bytes() < 100_000, "{}", moved.bytes());
        assert!(tokio::time::timeout(Duration::from_secs(20), moved.still(Duration::from_secs(30))).await.is_err());
        moved.still(Duration::from_secs(30)).await;
        assert!(gone.try_recv() == Err(mpsc::error::TryRecvError::Empty));
        assert!(client.take(200_000).await == Some([[7; 100_000], [8; 100_000]].concat()));
        drop(out);
        assert_eq!((gone.recv().await, moved.bytes()), (None, 200_000));
        assert_eq!(client.ask(get("/v1/messages/1", &token_of("vm-1"))).await.status, 200, "the connection goes on");
        rig.work.asked();

        // A refusal is an ordinary answer.
        let refused = client.ask(&ask).await;
        assert_eq!((refused.status, refused.code(), refused.closes()), (404, Some(Code::NoSuchMessage), false));

        // One that breaks off, one that is longer than it said, and one that is cut from behind while its reader takes nothing:
        // the connection ends, and whoever waits for the rest knows.
        for (what, bytes) in [("too short", 60_000), ("too long", 100_001), ("cut", 60_000)] {
            let mut client = rig.connect_with(4 * KIB).await;
            let (out, _moved, mut gone) = rig.work.will_give(100_000);
            client.say(&ask).await;
            out.send(Bytes::from(vec![7; bytes])).await.expect("taken");
            if what == "cut" {
                assert_eq!(client.head().await.map(|head| head.status), Some(200));
                let cut = rig.work.cut.lock().unwrap().take().expect("a file runs");
                cut.cancel();
                assert_eq!(gone.recv().await, None);
            }
            drop(out);
            assert_eq!(client.take(100_000).await, None, "{what}");
            assert_eq!(gone.recv().await, None, "{what}");
        }

        // The caller goes away.
        let mut client = rig.connect_with(4 * KIB).await;
        let (out, _moved, mut gone) = rig.work.will_give(100_000);
        client.say(&ask).await;
        out.send(Bytes::from(vec![7; 50_000])).await.expect("taken");
        assert_eq!(client.head().await.map(|head| head.status), Some(200));
        drop(client);
        assert_eq!(gone.recv().await, None);
        assert!(out.is_closed());
    }

    /// The face over real sockets, and its address.
    async fn served(rig: &Rig) -> (tokio::task::JoinHandle<()>, std::net::SocketAddr) {
        served_at(rig, "127.0.0.1:0").await
    }

    async fn served_at(rig: &Rig, addr: &str) -> (tokio::task::JoinHandle<()>, std::net::SocketAddr) {
        let port = Port::open(addr.parse().expect("an address")).await.expect("a port");
        let at = port.0.local_addr().expect("an address");
        (tokio::spawn(Arc::clone(&rig.face).serve(port, rig.stop.clone())), at)
    }

    /// By itself the kernel gives a connection more, and lets it grow to megabytes.
    #[tokio::test]
    async fn a_connection_has_small_buffers_in_the_kernel() {
        async fn sizes(listener: &TcpListener) -> [usize; 2] {
            let _far = TcpStream::connect(listener.local_addr().expect("an address")).await.expect("a connection");
            let (near, _) = listener.accept().await.expect("a connection");
            let near = TcpSocket::from_std_stream(near.into_std().expect("a socket"));
            [near.send_buffer_size(), near.recv_buffer_size()].map(|size| size.expect("a size") as usize)
        }
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let port = Port::open(addr.parse().expect("an address")).await.expect("a port");
            let (ours, usual) = (sizes(&port.0).await, sizes(&TcpListener::bind(addr).await.expect("a port")).await);
            assert!(ours[0] < usual[0] && ours[1] < usual[1], "{ours:?}, by itself {usual:?}");
            // macOS makes them larger than it was told: whole segments of the loopback, of 16 KiB each.
            if cfg!(target_os = "linux") {
                assert!(ours.iter().sum::<usize>() <= SOCKETS_MAX / CONNS as usize, "{ours:?}");
            }
        }
    }

    async fn dialled(at: std::net::SocketAddr) -> io::Result<Client<TcpStream>> {
        Client::try_over(TcpStream::connect(at).await?).await
    }

    /// Over loopback: requests, the refusal of a token with a large body behind it, forged tokens, and the stop.
    #[tokio::test]
    async fn it_serves_over_real_sockets() {
        let rig = Rig::new();
        let (serving, at) = served(&rig).await;
        let (_lines, next) = mpsc::channel(1);
        *rig.work.lines.lock().unwrap() = Some(next);
        let mut client = dialled(at).await.expect("a connection");
        let body = "x".repeat(BODY_MAX);
        assert_eq!(client.ask(post("/v1/messages", &token_of("vm-1"), &body)).await.status, 200);
        assert_eq!(rig.work.asked()[0].2.len(), BODY_MAX);

        // The whole body is written before the answer is read: it must not be lost to a reset.
        for _ in 0..3 {
            let mut stranger = dialled(at).await.expect("a connection");
            assert_eq!(stranger.ask(post("/v1/messages", &forged(), &body)).await.status, 401);
        }
        assert_eq!(rig.work.refused_now(), vec![(None, Code::TokenRefused); 3]);
        let mut listener = dialled(at).await.expect("a connection");
        drop(client);
        listener.say(get("/v1/listen", &token_of("vm-1"))).await;
        assert_eq!(listener.head().await.map(|r| r.status), Some(200));

        // A listener that does not end by itself is cut 5 s after the stop.
        tokio::time::pause();
        let stopped = Instant::now();
        rig.stop.cancel();
        serving.await.expect("no panic");
        assert_eq!(stopped.elapsed().as_secs(), 5);
        assert!(!listener.more().await);
        assert!(TcpStream::connect(at).await.is_err(), "the port is closed");
        rig.all_gone().await;
    }

    /// One socket at `[::]`, as production has it: the bastion comes over IPv6, and a MicroVM's IPv4 address is read as such
    /// and not as `::ffff:a.b.c.d`. Each is counted on its side.
    #[tokio::test]
    async fn one_port_takes_both_sides() {
        let rig = Rig::new();
        let (_serving, at) = served_at(&rig, "[::]:0").await;
        for from in [From::Inside, From::Bastion] {
            let mut client = dialled((ip(from), at.port()).into()).await.expect("a connection");
            assert_eq!(client.ask(get("/v1/listen", &forged())).await.status, 401);
            assert_eq!(rig.work.refused_from(), [from]);
        }
    }
}
