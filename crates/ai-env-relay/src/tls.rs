//! The relay's TLS (R-1 to R-3): the server config, `Peered`, `PeerInfo`, `Face`. Production builds a
//! `Peered` only here, in `RelayApp::admit` through `accept` (R-76).
//!
//! `tls.pem` gives each face its `rustls::ServerConfig` (`TlsConfigs`, R-3, R-3a, R-124): TLS 1.3 only on aws-lc-rs,
//! ALPN `h2`, no resumption and no early data; the public face requires a client certificate under the CA, the private
//! face asks for none. The relay's own graph has no rustls `tls12`, so its release binary cannot speak TLS 1.2 at all
//! (`make check-features`).
//!
//! Both faces agree on a hybrid key exchange with every client that offers one of `ai_env_worker::tls::RELAY_KX`, on
//! P-384 or X25519 with one that offers neither, and refuse a client with none of the four (`transition_provider`
//! there). `PeerInfo` carries each connection's group, and `KxCounts` counts both kinds: they tell when no client needs
//! the classical groups any more.
//!
//! A public connection's use (R-2a, R-6) is kept here too: `ConnUse` is its state from the accept to the close,
//! `Conns` finds it by `conn_seq` for `open()`, and the cut it carries ends the connection under hyper's feet.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::NamedGroup;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::limits::{ConnSlot, TokenBucket};

/// Every connection's sequence number, process-unique (R-6 keys on it).
static CONN_SEQ: AtomicU64 = AtomicU64::new(1);

/// One listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Face {
    /// 443, `WorkerTunnel`, the internet.
    Public,
    /// 7443, `Relay`, the VMs.
    Private,
}

impl Face {
    /// The peer line's `face`.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Face::Public => "public",
            Face::Private => "private",
        }
    }
}

/// A connection's peer, in every request's extensions (tonic's `ConnectInfo`).
#[derive(Debug, Clone, Copy)]
pub struct PeerInfo {
    /// The peer's address.
    pub ip: std::net::IpAddr,
    /// The connection's sequence number.
    pub conn_seq: u64,
    /// The SHA-256 of the client's leaf certificate (R-125): the public face requires one, the private face asks for
    /// none, so there it is `None`.
    pub cert_fp: Option<[u8; 32]>,
    /// The group of its TLS key exchange; `None` without TLS (`Peered::new`).
    pub kx: Option<NamedGroup>,
}

impl PeerInfo {
    /// The tunnel line's `kx`: its group's word, empty without TLS.
    pub(crate) fn kx_word(&self) -> &'static str {
        self.kx.map_or("", |group| kx_kind(group).0)
    }
}

/// A group's word, and whether it is hybrid: ML-KEM joined with an elliptic curve. The match is this file's own because
/// rustls' `post_quantum_secure` leaves out secp384r1MLKEM1024.
fn kx_kind(group: NamedGroup) -> (&'static str, bool) {
    match group {
        NamedGroup::secp384r1MLKEM1024 => ("secp384r1mlkem1024", true),
        NamedGroup::X25519MLKEM768 => ("x25519mlkem768", true),
        NamedGroup::X25519 => ("x25519", false),
        NamedGroup::secp384r1 => ("secp384r1", false),
        _ => ("other", false),
    }
}

/// The TLS handshakes completed on both faces since the relay started, by their key exchange: the status line's
/// `kx_hybrid` and `kx_classic`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KxCounts {
    pub(crate) hybrid: u64,
    pub(crate) classic: u64,
}

impl KxCounts {
    /// Counts `peer`'s handshake; a full count stays full. What is not known to be hybrid is classical.
    pub(crate) fn add(&mut self, peer: &PeerInfo) {
        let hybrid = peer.kx.is_some_and(|group| kx_kind(group).1);
        let count = if hybrid { &mut self.hybrid } else { &mut self.classic };
        *count = count.saturating_add(1);
    }
}

/// A byte stream with its peer and its connection slot.
pub struct Peered<IO> {
    io: IO,
    info: PeerInfo,
    /// Held for its drop: the connection's admission slot is released when the connection goes (R-2).
    #[allow(dead_code)]
    slot: Option<ConnSlot>,
    /// Its TLS accept (or `new`): R-2a's `Open` deadline and R-9's handshake budget count from here (F24).
    accepted: Instant,
    /// R-2a's cut, on the public face (`watch`): once it fires, reads end and writes fail, so hyper drops the
    /// connection and its slot with it.
    cut: Option<Cut>,
}

impl<IO> Peered<IO> {
    /// A stream from `ip` whose client presented the certificate of `cert_fp` (public for the tests and the lead's
    /// integration test, which serve plaintext duplex streams in-process, so there a fingerprint is only a label;
    /// production goes through `admit`).
    pub fn new(io: IO, ip: std::net::IpAddr, cert_fp: Option<[u8; 32]>) -> Peered<IO> {
        Peered { io, info: PeerInfo { ip, conn_seq: CONN_SEQ.fetch_add(1, Ordering::SeqCst), cert_fp, kx: None }, slot: None, accepted: Instant::now(), cut: None }
    }

    /// Its peer.
    pub fn info(&self) -> PeerInfo {
        self.info
    }

    /// When it was accepted.
    pub(crate) fn accepted(&self) -> Instant {
        self.accepted
    }

    /// R-2a: `conn`'s cut ends this stream; dropping the stream tells `conn` it is gone.
    pub(crate) fn watch(&mut self, conn: &ConnUse) {
        let (cut, gone) = (conn.cut.clone(), conn.gone.clone());
        self.cut = Some(Cut { read: Box::pin(cut.clone().cancelled_owned()), write: Box::pin(cut.cancelled_owned()), gone });
    }
}

/// R-2a's cut of one connection, as its stream sees it.
struct Cut {
    read: Pin<Box<WaitForCancellationFutureOwned>>,
    write: Pin<Box<WaitForCancellationFutureOwned>>,
    /// Cancelled when the stream is dropped: the connection's watch ends with it.
    gone: CancellationToken,
}

impl Drop for Cut {
    fn drop(&mut self) {
        self.gone.cancel();
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Peered<IO> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let Some(cut) = self.cut.as_mut() {
            if cut.read.as_mut().poll(cx).is_ready() {
                // R-2a: the cut reads as the connection's end.
                return Poll::Ready(Ok(()));
            }
        }
        // R-107, LD-R60: a public connection charges its read budget with every decrypted byte it reads, every HTTP/2
        // frame included: from its accept the unauthenticated budget (`meter_unauthenticated`), from its AuthOk its
        // tunnel's. Short (its bytes, or its frames: `Metered::stall`), it reads nothing more, and R-2a's cut, whose read
        // has just registered this waker, ends the connection: at its deadline before an AuthOk, after a tunnel's close
        // once it had one.
        let meter = metered(self.info.conn_seq);
        let stalls = self.cut.is_some();
        if stalls && meter.as_ref().is_some_and(|m| m.short.is_cancelled()) {
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        if let (Some(m), Poll::Ready(Ok(()))) = (&meter, &read) {
            let n = (buf.filled().len() - before) as u64;
            if n > 0 && !m.charge(n, Instant::now()) && stalls {
                buf.set_filled(before);
                return Poll::Pending;
            }
        }
        read
    }
}

impl<IO: AsyncWrite + Unpin> Peered<IO> {
    /// The cut, for a writer: it fails every write from then on, and wakes one waiting on a full socket.
    fn write_cut(&mut self, cx: &mut Context<'_>) -> bool {
        self.cut.as_mut().is_some_and(|cut| cut.write.as_mut().poll(cx).is_ready())
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Peered<IO> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.write_cut(cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_cut(cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_cut(cx) {
            // Nothing more reaches the peer: the stream's drop closes the socket.
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl<IO> tonic::transport::server::Connected for Peered<IO> {
    type ConnectInfo = PeerInfo;

    fn connect_info(&self) -> PeerInfo {
        self.info
    }
}

/// Where a public connection is in its one use (R-2a, R-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// Accepted, no `Open` yet.
    Waiting,
    /// Its `Open` came in time; the tunnel lives.
    Open,
    /// Its tunnel ended: the grace for the last frames, then the cut.
    Ended,
    /// Cut, or never to carry a tunnel.
    Cut,
}

/// Why `open()` refuses a connection's `Open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenRefused {
    /// R-6: the connection carried one already; `open()` closes the connection.
    Second,
    /// R-2a: its deadline passed, or the relay stops; the cut is under way.
    Closing,
}

/// One public connection, from its accept to its close (R-2a). Synchronous: the watch that awaits on it is
/// `serve.rs`'s, on tokens cloned out of it.
pub(crate) struct ConnUse {
    state: Mutex<Use>,
    /// Its TLS accept: the one handshake budget (`handshake_timeout_ms`) of its `Open`, `Hello` and `AuthProof`
    /// counts from here (R-2a, R-9, F24).
    accepted: Instant,
    /// Ends the connection (its stream's reads end, its writes fail).
    cut: CancellationToken,
    /// The connection's stream was dropped.
    gone: CancellationToken,
    /// Its tunnel ended: the tunnel's task or its response stream went, whichever first, or `open()` refused it (R-126).
    ended: CancellationToken,
}

impl ConnUse {
    fn new(accepted: Instant) -> ConnUse {
        ConnUse { state: Mutex::new(Use::Waiting), accepted, cut: CancellationToken::new(), gone: CancellationToken::new(), ended: CancellationToken::new() }
    }

    /// Its TLS accept.
    pub(crate) fn accepted(&self) -> Instant {
        self.accepted
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Use> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// R-6, R-2a: the connection's first `Open`, before its deadline.
    pub(crate) fn open(&self) -> Result<(), OpenRefused> {
        let mut state = self.state();
        match *state {
            Use::Waiting => {
                *state = Use::Open;
                Ok(())
            }
            Use::Open | Use::Ended => Err(OpenRefused::Second),
            Use::Cut => Err(OpenRefused::Closing),
        }
    }

    /// Its tunnel ended (`TunnelEnd`'s drop; idempotent).
    fn end(&self) {
        {
            let mut state = self.state();
            if *state == Use::Open {
                *state = Use::Ended;
            }
        }
        self.ended.cancel();
    }

    /// The deadline, or the relay's stop, with no `Open`: true when this cut the connection.
    pub(crate) fn expire(&self) -> bool {
        {
            let mut state = self.state();
            if *state != Use::Waiting {
                return false;
            }
            *state = Use::Cut;
        }
        self.cut.cancel();
        true
    }

    /// Cuts the connection (its tunnel's grace is over).
    pub(crate) fn cut(&self) {
        *self.state() = Use::Cut;
        self.cut.cancel();
    }

    /// Cancelled when the connection's stream is dropped.
    pub(crate) fn gone(&self) -> CancellationToken {
        self.gone.clone()
    }

    /// Cancelled when its tunnel ended.
    pub(crate) fn ended(&self) -> CancellationToken {
        self.ended.clone()
    }
}

/// Ends its connection's tunnel when dropped (R-2a): the tunnel's task and its response stream each hold one, and
/// the first to go starts the connection's grace; `open()`'s refusal (R-126) drops one at once.
pub(crate) struct TunnelEnd(Arc<ConnUse>);

impl TunnelEnd {
    pub(crate) fn new(conn: &Arc<ConnUse>) -> TunnelEnd {
        TunnelEnd(Arc::clone(conn))
    }
}

impl Drop for TunnelEnd {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// The public face's connections by `conn_seq`, each entry from its watch's start to its end (R-2a).
#[derive(Default)]
pub(crate) struct Conns {
    map: Mutex<HashMap<u64, Arc<ConnUse>>>,
}

impl Conns {
    /// A new connection's use, accepted at `accepted`.
    pub(crate) fn insert(&self, conn_seq: u64, accepted: Instant) -> Arc<ConnUse> {
        let conn = Arc::new(ConnUse::new(accepted));
        self.map.lock().unwrap_or_else(PoisonError::into_inner).insert(conn_seq, Arc::clone(&conn));
        conn
    }

    /// A connection's use, while its watch runs.
    pub(crate) fn get(&self, conn_seq: u64) -> Option<Arc<ConnUse>> {
        self.map.lock().unwrap_or_else(PoisonError::into_inner).get(&conn_seq).cloned()
    }

    /// Forgets a connection (its watch ended).
    pub(crate) fn remove(&self, conn_seq: u64) {
        self.map.lock().unwrap_or_else(PoisonError::into_inner).remove(&conn_seq);
    }

    /// How many connections are watched now (`RelayApp::public_conns`).
    pub(crate) fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// R-103's and R-105's budgets of a private connection's watch.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PrivateBudget {
    /// No request whose token verified within this of the TLS accept: `auth_timeout` (`handshake_timeout_ms`).
    pub(crate) token: Duration,
    /// Verified, no request pending, its last request's start or end this long ago: `idle` (`private_idle_s`).
    pub(crate) idle: Duration,
    /// A concluded call whose stream is not dropped this long after: `undrained` (`UNDRAINED_GRACE`).
    pub(crate) undrained: Duration,
    /// Faulted this long ago, so the last refusal's status can leave: `bad_tokens` (`TUNNEL_END_GRACE`).
    pub(crate) faulted: Duration,
}

/// What a private connection's watch reads (R-103, R-105).
struct PrivateState {
    /// A request's token verified.
    verified: bool,
    /// Requests pending: each from its handler's start to its answer, or to its call's conclusion (R-106).
    pending: u32,
    /// The last request's start or end.
    last: Instant,
    /// Tokens refused on this connection (R-105); a verified one resets nothing.
    refused: u32,
    /// When `refused` reached `private_faults_max`.
    faulted_at: Option<Instant>,
    /// The connection's call streams by id, each with when its call concluded; a stream leaves when it is dropped.
    streams: HashMap<u64, Option<Instant>>,
    next_stream: u64,
}

/// One private connection, from its TLS accept to its close (R-103, R-105). Synchronous: the watch that awaits on it
/// is `serve.rs`'s, woken through `changed` at each change of what it reads.
pub(crate) struct PrivateConn {
    state: Mutex<PrivateState>,
    /// Its TLS accept: the token deadline counts from here.
    accepted: Instant,
    /// Ends the connection (its stream's reads end, its writes fail), as R-2a's cut.
    cut: CancellationToken,
    /// The connection's stream was dropped.
    gone: CancellationToken,
    changed: tokio::sync::Notify,
}

impl PrivateConn {
    fn new(accepted: Instant) -> PrivateConn {
        let state = PrivateState { verified: false, pending: 0, last: accepted, refused: 0, faulted_at: None, streams: HashMap::new(), next_stream: 0 };
        PrivateConn { state: Mutex::new(state), accepted, cut: CancellationToken::new(), gone: CancellationToken::new(), changed: tokio::sync::Notify::new() }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PrivateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the watch (a permit is kept when it is not waiting, so no change is missed).
    fn touch(&self) {
        self.changed.notify_one();
    }

    /// R-105: the connection reached `private_faults_max`: its requests are refused before any token is verified.
    pub(crate) fn faulted(&self) -> bool {
        self.state().faulted_at.is_some()
    }

    /// R-103: a request's token verified: the token deadline is met.
    pub(crate) fn verified(&self) {
        let first = !std::mem::replace(&mut self.state().verified, true);
        if first {
            self.touch();
        }
    }

    /// R-105: a token refused (a session token's `Missing` or `Token`, never the relay's own `NotLoaded`; an agent token
    /// that no Mac minted so); true when this refusal
    /// faulted the connection, at `max`.
    pub(crate) fn refused(&self, max: u32, now: Instant) -> bool {
        let mut s = self.state();
        s.refused = s.refused.saturating_add(1);
        if s.faulted_at.is_some() || s.refused < max {
            return false;
        }
        s.faulted_at = Some(now);
        drop(s);
        self.touch();
        true
    }

    /// R-103: a request started at `now`; it is pending until the guard goes (its answer, or its call's conclusion).
    pub(crate) fn request(self: &Arc<Self>, now: Instant) -> Pending {
        {
            let mut s = self.state();
            s.pending = s.pending.saturating_add(1);
            s.last = now;
        }
        self.touch();
        Pending { conn: Arc::clone(self) }
    }

    /// R-103: a call's stream on this connection, its call not concluded yet (`StreamMark::concluded` says when).
    pub(crate) fn stream(self: &Arc<Self>) -> StreamMark {
        let mut s = self.state();
        let id = s.next_stream;
        s.next_stream += 1;
        s.streams.insert(id, None);
        StreamMark { conn: Arc::clone(self), id }
    }

    /// R-103, R-105: the connection's next cut and its peer line's reason, or None while none is due. Before a
    /// verified token, the token deadline from the accept; after it, with no request pending, the idle cut from the
    /// last request; a concluded call's undrained stream, `undrained` after it; a faulted connection, `bad_tokens`.
    pub(crate) fn next_cut(&self, b: &PrivateBudget) -> Option<(Instant, &'static str)> {
        let s = self.state();
        let mut next: Option<(Instant, &'static str)> = None;
        let mut sooner = |at: Instant, reason: &'static str| {
            if next.is_none_or(|(t, _)| at < t) {
                next = Some((at, reason));
            }
        };
        if !s.verified {
            sooner(self.accepted + b.token, "auth_timeout");
        }
        if let Some(at) = s.faulted_at {
            sooner(at + b.faulted, "bad_tokens");
        }
        if s.verified && s.pending == 0 {
            sooner(s.last + b.idle, "idle");
        }
        if let Some(at) = s.streams.values().flatten().min() {
            sooner(*at + b.undrained, "undrained");
        }
        next
    }

    /// The watch's wake-up: a change of what `next_cut` reads.
    pub(crate) fn changed(&self) -> tokio::sync::futures::Notified<'_> {
        self.changed.notified()
    }

    /// Cuts the connection (R-2a's cut: reads end, writes fail).
    pub(crate) fn cut(&self) {
        self.cut.cancel();
    }

    /// Cancelled when the connection's stream is dropped.
    pub(crate) fn gone(&self) -> CancellationToken {
        self.gone.clone()
    }
}

/// R-103: one pending request of a private connection, from its handler's start to its answer (`ListSources`) or to
/// its call's conclusion (`Call`, R-106, held in the call's permits).
pub(crate) struct Pending {
    conn: Arc<PrivateConn>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        {
            let mut s = self.conn.state();
            s.pending = s.pending.saturating_sub(1);
            s.last = Instant::now();
        }
        self.conn.touch();
    }
}

/// R-103: one call's stream on its private connection. From its call's conclusion until the stream is dropped
/// (`drained`, or this mark's drop), the stream holds the connection to `UNDRAINED_GRACE`.
pub(crate) struct StreamMark {
    conn: Arc<PrivateConn>,
    id: u64,
}

impl StreamMark {
    /// The call concluded at `now` (the first conclusion counts).
    pub(crate) fn concluded(&self, now: Instant) {
        let changed = match self.conn.state().streams.get_mut(&self.id) {
            Some(at @ None) => {
                *at = Some(now);
                true
            }
            _ => false,
        };
        if changed {
            self.conn.touch();
        }
    }

    /// The stream was dropped (hyper handed its last frame on, or the client went).
    pub(crate) fn drained(&self) {
        let was = self.conn.state().streams.remove(&self.id).is_some();
        if was {
            self.conn.touch();
        }
    }
}

impl Drop for StreamMark {
    fn drop(&mut self) {
        self.drained();
    }
}

impl<IO> Peered<IO> {
    /// R-103: `conn`'s cut ends this private stream, as R-2a's ends a public one; dropping the stream tells `conn` it
    /// is gone.
    pub(crate) fn watch_private(&mut self, conn: &PrivateConn) {
        let (cut, gone) = (conn.cut.clone(), conn.gone.clone());
        self.cut = Some(Cut { read: Box::pin(cut.clone().cancelled_owned()), write: Box::pin(cut.cancelled_owned()), gone });
    }
}

/// The private face's connections by `conn_seq`, each from its watch's start to its end (R-103).
#[derive(Default)]
pub(crate) struct PrivateConns {
    map: Mutex<HashMap<u64, Arc<PrivateConn>>>,
}

impl PrivateConns {
    /// A new connection's state, accepted at `accepted`.
    pub(crate) fn insert(&self, conn_seq: u64, accepted: Instant) -> Arc<PrivateConn> {
        let conn = Arc::new(PrivateConn::new(accepted));
        self.map.lock().unwrap_or_else(PoisonError::into_inner).insert(conn_seq, Arc::clone(&conn));
        conn
    }

    /// A connection's state, while its watch runs.
    pub(crate) fn get(&self, conn_seq: u64) -> Option<Arc<PrivateConn>> {
        self.map.lock().unwrap_or_else(PoisonError::into_inner).get(&conn_seq).cloned()
    }

    /// Forgets a connection (its watch ended).
    pub(crate) fn remove(&self, conn_seq: u64) {
        self.map.lock().unwrap_or_else(PoisonError::into_inner).remove(&conn_seq);
    }
}

/// R-107, LD-R60: one public connection's inbound bytes budget: its tunnel's from its AuthOk, the unauthenticated one
/// before that.
struct Meter {
    bucket: Mutex<TokenBucket>,
    /// Cancelled once the budget ran short: the connection reads nothing more, and a tunnel closes `inbound rate`. The
    /// connection's one token: a budget that replaces another keeps it (`Metered::install`).
    short: CancellationToken,
}

impl Meter {
    /// `per_min` bytes a minute, its burst the same.
    fn new(per_min: u32, now: Instant, short: CancellationToken) -> Arc<Meter> {
        Arc::new(Meter { bucket: Mutex::new(TokenBucket::new(per_min, per_min, now)), short })
    }

    /// Charges `n` bytes; false (and short from then on) when the budget lacks them.
    fn charge(&self, n: u64, now: Instant) -> bool {
        if self.short.is_cancelled() {
            return false;
        }
        if self.bucket.lock().unwrap_or_else(PoisonError::into_inner).take_n(n, now) {
            return true;
        }
        self.short.cancel();
        false
    }

    /// LD-R53: gives `n` bytes back, never above the burst; a budget that ran short stays short.
    fn refund(&self, n: u64) {
        self.bucket.lock().unwrap_or_else(PoisonError::into_inner).give_n(n);
    }
}

/// The public connections' budgets by their process-unique `conn_seq`: a `Peered` holds no handle of the tunnel its
/// connection carries, so `poll_read` finds its budget here.
static METERS: RwLock<BTreeMap<u64, Arc<Meter>>> = RwLock::new(BTreeMap::new());

fn metered(conn_seq: u64) -> Option<Arc<Meter>> {
    METERS.read().unwrap_or_else(PoisonError::into_inner).get(&conn_seq).cloned()
}

/// Whether the connection `conn_seq` has a read budget now (no entry outlives its connection); for the tests.
#[doc(hidden)]
pub fn is_metered(conn_seq: u64) -> bool {
    metered(conn_seq).is_some()
}

/// LD-R60: a public connection's read budget from its TLS accept until its `AuthOk`: `bytes` a minute, its burst the
/// same. Short, the connection reads nothing more, so a flood with no key stops there and meets its deadline's fault
/// (R-102). `Metered::install` replaces it at the `AuthOk`, and the connection's watch ends with `unmeter`. It counts
/// decrypted bytes: TLS records below them (one-byte records, padding, KeyUpdates) take time, not tokens, so for wire
/// bytes and decrypt CPU the bound stays R-2's and the deadline.
pub(crate) fn meter_unauthenticated(conn_seq: u64, bytes: u32, now: Instant) {
    METERS.write().unwrap_or_else(PoisonError::into_inner).insert(conn_seq, Meter::new(bytes, now, CancellationToken::new()));
}

/// R-107: a tunnel's bytes budget (`per_min` bytes a minute, its burst the same) on its connection `conn_seq`, from
/// the tunnel's `AuthOk`, where it replaces the unauthenticated one (LD-R60), until this guard goes; a budget that ran
/// short, or a tunnel whose frames budget did (`stall`), keeps its connection reading nothing until the connection is
/// `gone` (R-2a's cut follows the tunnel's end), so the bytes it dropped are never followed by others. An
/// unauthenticated budget that ran short passes that on: the tunnel's budget starts short, and the tunnel closes
/// `inbound rate`.
pub(crate) struct Metered {
    conn_seq: u64,
    meter: Arc<Meter>,
    gone: Option<CancellationToken>,
}

impl Metered {
    pub(crate) fn install(conn_seq: u64, per_min: u32, now: Instant, gone: Option<CancellationToken>) -> Metered {
        let mut meters = METERS.write().unwrap_or_else(PoisonError::into_inner);
        // The budget this replaces may have dropped bytes, or be about to in a read already under way.
        let short = meters.get(&conn_seq).map_or_else(CancellationToken::new, |replaced| replaced.short.clone());
        let meter = Meter::new(per_min, now, short);
        meters.insert(conn_seq, Arc::clone(&meter));
        drop(meters);
        Metered { conn_seq, meter, gone }
    }

    /// Cancelled once the budget ran short.
    pub(crate) fn short(&self) -> CancellationToken {
        self.meter.short.clone()
    }

    /// LD-R53: a live call's chunk, which the relay asked for: its `encoded_len()` goes back to the budget. What that
    /// length does not count (HTTP/2's frames, padding, unknown protobuf fields) stays charged.
    pub(crate) fn refund(&self, n: u64) {
        self.meter.refund(n);
    }

    /// R-107: the tunnel's frames budget ran short: from now on its connection reads nothing more until it is gone,
    /// as when its bytes run short (the tunnel closes `inbound rate`, and R-2a's cut follows its end).
    pub(crate) fn stall(&self) {
        self.meter.short.cancel();
    }
}

/// Forgets a connection's budget (its tunnel's end, or its watch's).
pub(crate) fn unmeter(conn_seq: u64) {
    METERS.write().unwrap_or_else(PoisonError::into_inner).remove(&conn_seq);
}

impl Drop for Metered {
    fn drop(&mut self) {
        let conn_seq = self.conn_seq;
        if self.meter.short.is_cancelled() {
            if let (Some(gone), Ok(rt)) = (self.gone.take(), tokio::runtime::Handle::try_current()) {
                rt.spawn(async move {
                    gone.cancelled().await;
                    unmeter(conn_seq);
                });
                return;
            }
        }
        unmeter(conn_seq);
    }
}

/// Why `accept` refused a connection (R-2, R-102): the peer line's `reason`, and whether it is a fault of the peer's
/// (on the public face: every `tls_timeout`, and a `tls_failed` once the client sent a byte; a connection its client
/// closes before sending any, a bare TCP probe, is none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TlsRefused {
    /// `tls_timeout` or `tls_failed`.
    pub(crate) reason: &'static str,
    /// The client sent a byte, or held its slot to the timeout.
    pub(crate) fault: bool,
}

/// R-2's last step: TLS on an admitted connection within `within`, its slot kept for the connection's life, and the
/// fingerprint of the client's leaf (R-125) and the group of the key exchange in its `PeerInfo`.
pub(crate) async fn accept<IO>(
    config: Arc<rustls::ServerConfig>,
    io: IO,
    ip: std::net::IpAddr,
    slot: ConnSlot,
    within: Duration,
) -> Result<Peered<tokio_rustls::server::TlsStream<IO>>, TlsRefused>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(within, handshake(config, io)).await {
        Err(_) => Err(TlsRefused { reason: "tls_timeout", fault: true }),
        Ok(Err(sent)) => Err(TlsRefused { reason: "tls_failed", fault: sent }),
        Ok(Ok(stream)) => {
            let conn_seq = CONN_SEQ.fetch_add(1, Ordering::SeqCst);
            let cert_fp = stream.get_ref().1.peer_certificates().and_then(<[_]>::first).map(|leaf| sha256(leaf));
            let kx = stream.get_ref().1.negotiated_key_exchange_group().map(|group| group.name());
            Ok(Peered { io: stream, info: PeerInfo { ip, conn_seq, cert_fp, kx }, slot: Some(slot), accepted: Instant::now(), cut: None })
        }
    }
}

/// TLS on `io` with `config` (R-102): its first byte is read alone, so a client that closes before sending any is
/// told from a failed handshake, `Err(false)` from `Err(true)`. rustls's `Acceptor` is then fed that byte and reads
/// the rest of the ClientHello, and the handshake runs on `config` as `TlsAcceptor::accept` runs it.
async fn handshake<IO>(config: Arc<rustls::ServerConfig>, mut io: IO) -> Result<tokio_rustls::server::TlsStream<IO>, bool>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut first = [0u8; 1];
    if !matches!(io.read(&mut first).await, Ok(1)) {
        return Err(false);
    }
    let mut acceptor = rustls::server::Acceptor::default();
    acceptor.read_tls(&mut &first[..]).map_err(|_| true)?;
    let start = tokio_rustls::LazyConfigAcceptor::new(acceptor, io).await.map_err(|_| true)?;
    start.into_stream(config).await.map_err(|_| true)
}

/// A certificate's SHA-256.
fn sha256(der: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// The public face's verifier, given a client's leaf alone (R-124, LD-R61). webpki's path search parses every intermediate of
/// the client's chain at every node it visits, and only a candidate whose subject matches costs it budget, so one
/// `Certificate` message of 64 KiB from any allowed address, before any signature is looked at (a leaf, nine self-issued
/// certificates of its issuer's name, 1968 minimal others), cost 9 s of one core on an M-series Mac, against 0.3 ms
/// here. rustls runs that inside one poll, so `accept`'s timeout cannot interrupt it, and two of them stop the runtime's
/// two threads. The CA signs every leaf itself (pathlen:0), so a worker needs no intermediate: `[leaf, CA]` passes, a
/// chain through a sub-CA does not, and whatever else follows the leaf is never parsed. All the rest is
/// `WebPkiClientVerifier`'s; this narrows what it reads and accepts nothing it would refuse.
#[derive(Debug)]
struct LeafOnly(Arc<dyn rustls::server::danger::ClientCertVerifier>);

impl rustls::server::danger::ClientCertVerifier for LeafOnly {
    fn offer_client_auth(&self) -> bool {
        self.0.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.0.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _rest: &[CertificateDer<'_>],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        self.0.verify_client_cert(leaf, &[], now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.0.requires_raw_public_keys()
    }
}

/// `tls.pem`'s server configs: the two faces' (R-124), of which `admit` hands `accept` its face's, and the messenger's.
pub struct TlsConfigs {
    /// 443: a client certificate under the CA is mandatory.
    pub public: Arc<rustls::ServerConfig>,
    /// 7443: no client certificate (the VM client has none; the security group, `private_peers` and the token gate it).
    pub private: Arc<rustls::ServerConfig>,
    /// The messenger's port (`messenger::face`): no client certificate, the token alone opens it. Its clients all speak a
    /// hybrid key exchange, so it takes no other.
    pub messenger: Arc<rustls::ServerConfig>,
}

/// R-3 and R-124: both faces TLS 1.3 only on aws-lc-rs, ALPN h2, no resumption, no early data, the one chain and key;
/// refuses a key that does not match its leaf. The one certificate after the leaf (the CA, WM-R60's order) is the root
/// of the public face's client certificates, with no CRL and no intermediates (`LeafOnly`); the private face asks for
/// none. A second is refused: webpki takes any certificate it is given as an anchor, so one more in the parameter would
/// be a CA of its writer's own, and a refused file keeps the loaded config (`keeping_on_refusal`). The messenger's config
/// has the same chain and key and the same settings, but `relay_provider`'s groups alone, and speaks HTTP/1.1.
pub fn server_config(pem: &[u8]) -> Result<TlsConfigs, String> {
    server_config_on(ai_env_worker::tls::transition_provider(), pem)
}

/// `server_config` with `provider` for both faces and the client verifier.
fn server_config_on(provider: rustls::crypto::CryptoProvider, pem: &[u8]) -> Result<TlsConfigs, String> {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(pem).collect::<Result<_, _>>().map_err(|e| format!("tls.pem: a certificate does not parse ({e})"))?;
    if chain.is_empty() {
        return Err("tls.pem: no certificate".into());
    }
    let key = PrivateKeyDer::from_pem_slice(pem).map_err(|_| "tls.pem: no private key".to_string())?;
    let provider = Arc::new(provider);
    let mut roots = rustls::RootCertStore::empty();
    for ca in chain.iter().skip(1) {
        roots.add(ca.clone()).map_err(|e| format!("tls.pem: a CA certificate rustls refuses ({e})"))?;
    }
    if roots.is_empty() {
        return Err("tls.pem: no issuer for client certificates".into());
    }
    if chain.len() > 2 {
        return Err("tls.pem: more than one issuer for client certificates".into());
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .map_err(|e| format!("tls.pem: the client verifier: {e}"))?;
    let tls13_on = |provider| rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| format!("tls: {e}"));
    let tls13 = || tls13_on(Arc::clone(&provider));
    let serves = |e: rustls::Error| format!("tls.pem: the key does not serve the chain ({e})");
    let public = tls13()?.with_client_cert_verifier(Arc::new(LeafOnly(verifier))).with_single_cert(chain.clone(), key.clone_key()).map_err(serves)?;
    let private = tls13()?.with_no_client_auth().with_single_cert(chain.clone(), key.clone_key()).map_err(serves)?;
    let messenger = tls13_on(Arc::new(ai_env_worker::tls::relay_provider()))?.with_no_client_auth().with_single_cert(chain, key).map_err(serves)?;
    Ok(TlsConfigs { public: r3(public, b"h2"), private: r3(private, b"h2"), messenger: r3(messenger, b"http/1.1") })
}

/// R-3's settings on a built config, which speaks `protocol` alone.
fn r3(mut config: rustls::ServerConfig, protocol: &[u8]) -> Arc<rustls::ServerConfig> {
    config.alpn_protocols = vec![protocol.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unit 29: a public connection carries one `Open`, before its deadline (R-6, R-2a). The first `open` passes and a
    /// second is `Second`, before and after the tunnel's end; the deadline then cuts nothing, while the end cuts the
    /// connection only through the watch (`cut`). With no `Open`, the deadline cuts, and a late `Open` is `Closing`.
    #[test]
    fn a_public_connection_carries_one_open_before_its_deadline() {
        let conns = Conns::default();
        let at = Instant::now();
        let used = conns.insert(7, at);
        assert!(Arc::ptr_eq(&used, &conns.get(7).unwrap()));
        assert_eq!(used.accepted(), at, "the accept, for the handshake budget (F24)");
        assert_eq!(conns.len(), 1);
        assert_eq!(used.open(), Ok(()));
        assert_eq!(used.open(), Err(OpenRefused::Second));
        assert!(!used.expire(), "an Open came in time: the deadline cuts nothing");
        assert!(!used.cut.is_cancelled() && !used.ended.is_cancelled());
        let (task, stream) = (TunnelEnd::new(&used), TunnelEnd::new(&used));
        drop(task);
        assert!(used.ended.is_cancelled(), "the first end starts the grace");
        assert!(!used.cut.is_cancelled(), "the watch cuts, after the grace");
        drop(stream);
        assert_eq!(used.open(), Err(OpenRefused::Second));
        used.cut();
        assert!(used.cut.is_cancelled());
        assert_eq!(used.open(), Err(OpenRefused::Closing));
        conns.remove(7);
        assert!(conns.get(7).is_none());
        assert_eq!(conns.len(), 0);

        let idle = conns.insert(8, at);
        assert!(idle.expire(), "no Open by the deadline: cut");
        assert!(idle.cut.is_cancelled());
        assert!(!idle.expire(), "once");
        assert_eq!(idle.open(), Err(OpenRefused::Closing));
    }

    /// LD-R53: what `Metered` gives back its `Meter` may charge again, up to the burst; a budget that ran short stays
    /// short, whatever comes back, so the bytes it dropped are never followed by others.
    #[test]
    fn a_meter_takes_back_up_to_its_burst_and_stays_short() {
        let t0 = Instant::now();
        let conn_seq = CONN_SEQ.fetch_add(1, Ordering::SeqCst);
        let guard = Metered::install(conn_seq, 1000, t0, None);
        let meter = metered(conn_seq).expect("installed");
        assert!(meter.charge(900, t0));
        guard.refund(600);
        assert!(meter.charge(700, t0), "the 100 left and the 600 back");
        guard.refund(5000);
        assert!(meter.charge(1000, t0), "back up to its burst");
        assert!(!guard.short().is_cancelled());
        assert!(!meter.charge(1, t0), "nothing above it");
        assert!(guard.short().is_cancelled());
        guard.refund(1000);
        assert!(!meter.charge(1, t0), "short stays short");
        drop(guard);
        assert!(metered(conn_seq).is_none(), "no gone token: forgotten with its tunnel");
    }

    /// Unit 52 (LD-R60, R-107): a budget refills at its `per_min`, and a connection has one `short` across its budgets:
    /// one that ran short leaves the tunnel's short, and so does a read that held it as the tunnel's replaced it, so the
    /// bytes it dropped are never followed by others. One not short leaves the tunnel's whole.
    #[test]
    fn a_connections_budgets_refill_and_share_their_short() {
        let t0 = Instant::now();
        let conn_seq = CONN_SEQ.fetch_add(1, Ordering::SeqCst);
        meter_unauthenticated(conn_seq, 60_000, t0);
        let first = metered(conn_seq).expect("metered");
        assert!(first.charge(60_000, t0), "its burst");
        let later = t0 + Duration::from_secs(1);
        assert!(first.charge(1000, later), "a second's refill");
        assert!(!first.charge(1, later), "and no more");
        let tunnel = Metered::install(conn_seq, 1_000_000, later, None);
        assert!(tunnel.short().is_cancelled(), "short before its replacement");
        drop(tunnel);
        assert!(metered(conn_seq).is_none());

        let conn_seq = CONN_SEQ.fetch_add(1, Ordering::SeqCst);
        meter_unauthenticated(conn_seq, 1000, t0);
        let held = metered(conn_seq).expect("metered");
        let tunnel = Metered::install(conn_seq, 1_000_000, t0, None);
        assert!(!tunnel.short().is_cancelled(), "a budget not short leaves the tunnel's whole");
        assert!(metered(conn_seq).expect("the tunnel's").charge(1_000_000, t0), "the tunnel's own burst");
        assert!(!tunnel.short().is_cancelled());
        assert!(!held.charge(1001, t0), "a read under way");
        assert!(tunnel.short().is_cancelled(), "short as it was replaced");
    }

    /// Unit 30 (paused): the cut, as hyper sees the connection: a waiting read wakes to the end, writes fail, and the
    /// stream's drop tells the watch it is gone.
    #[tokio::test(start_paused = true)]
    async fn the_cut_ends_a_watched_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(1024);
        let mut peered = Peered::new(server, "198.51.100.7".parse().unwrap(), None);
        let conn = Arc::new(ConnUse::new(peered.accepted()));
        peered.watch(&conn);
        client.write_all(b"ab").await.unwrap();
        let mut two = [0u8; 2];
        peered.read_exact(&mut two).await.unwrap();
        peered.write_all(b"cd").await.unwrap();
        client.read_exact(&mut two).await.unwrap();
        assert_eq!(&two, b"cd");
        let reader = tokio::spawn(async move {
            let mut one = [0u8; 1];
            let n = peered.read(&mut one).await.unwrap();
            (n, peered)
        });
        tokio::task::yield_now().await;
        assert!(conn.expire());
        let (n, mut peered) = tokio::time::timeout(Duration::from_secs(5), reader).await.expect("the cut wakes a waiting read").unwrap();
        assert_eq!(n, 0, "a waiting read wakes to the end");
        assert_eq!(peered.write_all(b"x").await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(!conn.gone.is_cancelled());
        drop(peered);
        assert!(conn.gone.is_cancelled(), "the drop ends the watch");
    }

    /// A client on `provider` presenting `identity` (a leaf and its key, or none).
    fn client_on(provider: rustls::crypto::CryptoProvider, ca: &crate::test_certs::Ca, identity: Option<&crate::test_certs::Leaf>) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots);
        match identity {
            Some(leaf) => {
                let key = rustls_pki_types::PrivatePkcs8KeyDer::from(leaf.key_pkcs8.clone());
                builder.with_client_auth_cert(vec![CertificateDer::from(leaf.cert_der.clone())], key.into()).unwrap()
            }
            None => builder.with_no_client_auth(),
        }
    }

    /// One handshake in memory between `client` and `server`: both ends of it, or the server's error, if it refused.
    fn handshaken(server: &Arc<rustls::ServerConfig>, client: rustls::ClientConfig) -> Result<(rustls::ClientConnection, rustls::ServerConnection), rustls::Error> {
        let name = rustls_pki_types::ServerName::try_from("ai-env-relay").unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::clone(server)).unwrap();
        for _ in 0..8 {
            let mut flight = Vec::new();
            client.write_tls(&mut flight).unwrap();
            // One `read_tls` takes 4 KiB at most, and hybrid key shares bring a flight near that.
            let mut rest = flight.as_slice();
            while !rest.is_empty() {
                server.read_tls(&mut rest).unwrap();
                server.process_new_packets()?;
            }
            let mut flight = Vec::new();
            server.write_tls(&mut flight).unwrap();
            let mut rest = flight.as_slice();
            while !rest.is_empty() {
                client.read_tls(&mut rest).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert!(!server.is_handshaking(), "the handshake ended");
        Ok((client, server))
    }

    /// One handshake between a client presenting `identity` (a leaf and its key, or none) and `server`; the server's
    /// error, if it refused, and the fingerprint of what the client presented.
    fn handshake_with(server: Arc<rustls::ServerConfig>, ca: &crate::test_certs::Ca, identity: Option<&crate::test_certs::Leaf>) -> Result<Option<[u8; 32]>, rustls::Error> {
        let (_, server) = handshaken(&server, client_on(rustls::crypto::aws_lc_rs::default_provider(), ca, identity))?;
        Ok(server.peer_certificates().and_then(<[_]>::first).map(|leaf| sha256(leaf)))
    }

    /// 32 bytes made at run time, a test key's seed.
    fn seed() -> [u8; 32] {
        let mut seed = [0u8; 32];
        aws_lc_rs::rand::fill(&mut seed).unwrap();
        seed
    }

    /// Each group's word and count, as a tunnel line and the status line have them: a group with no word is `other` and
    /// classical, a connection without TLS has none; a full count stays full. Every group the relay takes has a word of
    /// its own, and `RELAY_KX`'s alone are hybrid.
    #[test]
    fn a_groups_word_and_count_follow_its_kind() {
        let cases = [
            (Some(NamedGroup::secp384r1MLKEM1024), "secp384r1mlkem1024", true),
            (Some(NamedGroup::X25519MLKEM768), "x25519mlkem768", true),
            (Some(NamedGroup::X25519), "x25519", false),
            (Some(NamedGroup::secp384r1), "secp384r1", false),
            (Some(NamedGroup::secp256r1), "other", false),
            (Some(NamedGroup::Unknown(0x4242)), "other", false),
            (None, "", false),
        ];
        for (kx, word, hybrid) in cases {
            let peer = PeerInfo { ip: "198.51.100.7".parse().unwrap(), conn_seq: 1, cert_fp: None, kx };
            assert_eq!(peer.kx_word(), word, "{kx:?}");
            let mut counts = KxCounts::default();
            counts.add(&peer);
            assert_eq!(counts, KxCounts { hybrid: u64::from(hybrid), classic: u64::from(!hybrid) }, "{kx:?}");
            let full = KxCounts { hybrid: u64::MAX, classic: u64::MAX };
            let mut counts = full;
            counts.add(&peer);
            assert_eq!(counts, full, "{kx:?}");
        }
        let hybrid: Vec<NamedGroup> = ai_env_worker::tls::RELAY_KX.iter().map(|g| g.name()).collect();
        for group in ai_env_worker::tls::transition_provider().kx_groups.iter().map(|g| g.name()) {
            let (word, kind) = kx_kind(group);
            assert!(word != "other" && kind == hybrid.contains(&group), "{group:?}: {word}, {kind}");
        }
    }

    /// The clients of this release, the VM's (its own config) on the private face and one like the worker's (its
    /// endpoint's groups, with a certificate; the endpoint itself meets `relay_provider` in ai-env-worker's tests) on the
    /// public one, against the relays of other releases: one that takes the hybrid groups alone (`relay_provider`)
    /// serves both in one round trip, and so does one of rustls 0.23.46's list, where both get X25519MLKEM768. A client
    /// that has X25519 alone is refused by the first and served by this release's.
    #[test]
    fn this_releases_clients_reach_the_relays_before_and_after_it() {
        use crate::test_certs::{tls_pem, Ca};
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        use rustls::crypto::{CryptoProvider, SupportedKxGroup};
        use rustls::HandshakeKind::Full;
        let ca = Ca::new("test relay CA", seed());
        let pem = tls_pem(&ca.leaf(1, &["ai-env-relay"], &[[10, 42, 0, 20]], seed()), &ca);
        let certificate = ca.client_leaf(2, "worker-a", seed());
        let provider_of = |kx_groups: &[&'static dyn SupportedKxGroup]| CryptoProvider { kx_groups: kx_groups.to_vec(), ..default_provider() };
        let vm = || ai_env_relay_client::tls::client_config(&ca.cert_der).unwrap();
        let worker = || client_on(ai_env_worker::tls::transition_provider(), &ca, Some(&certificate));
        let agreed = |server: &Arc<rustls::ServerConfig>, client: rustls::ClientConfig| {
            handshaken(server, client).map(|(client, _)| (client.negotiated_key_exchange_group().unwrap().name(), client.handshake_kind().unwrap()))
        };

        let after = server_config_on(ai_env_worker::tls::relay_provider(), pem.as_bytes()).unwrap();
        assert_eq!(agreed(&after.private, vm()), Ok((NamedGroup::secp384r1MLKEM1024, Full)));
        assert_eq!(agreed(&after.public, worker()), Ok((NamedGroup::secp384r1MLKEM1024, Full)));

        let older = [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1, kx_group::X25519MLKEM768];
        let before = server_config_on(provider_of(&older), pem.as_bytes()).unwrap();
        assert_eq!(agreed(&before.private, vm()), Ok((NamedGroup::X25519MLKEM768, Full)));
        assert_eq!(agreed(&before.public, worker()), Ok((NamedGroup::X25519MLKEM768, Full)));

        let this = server_config(pem.as_bytes()).unwrap();
        let classical = || client_on(provider_of(&[kx_group::X25519]), &ca, Some(&certificate));
        for (this, after) in [(&this.public, &after.public), (&this.private, &after.private)] {
            assert_eq!(agreed(this, classical()), Ok((NamedGroup::X25519, Full)));
            assert_eq!(agreed(after, classical()), Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)));
        }
    }

    /// Unit 45 (R-124): each face has its own config, from one `tls.pem`. A client with no certificate is refused by
    /// the public one and served by the private one; a client certificate under the CA passes the public one, which
    /// sees its fingerprint, and the private one never asks for it. Both are R-3's. A `tls.pem` with nothing after its
    /// leaf has no issuer; one with two certificates after it has more than one; a block after its leaf that is no
    /// certificate is one rustls refuses, even after the CA.
    #[test]
    fn server_config_builds_a_config_for_each_face() {
        use crate::test_certs::{pem_block, tls_pem, Ca, KEY_LABEL};
        use crate::test_keys::key_seed;
        let ca = Ca::new("test relay CA", key_seed(11));
        let leaf = ca.leaf(1, &["ai-env-relay"], &[[10, 42, 0, 20]], key_seed(12));
        let client = ca.client_leaf(2, "worker-a", key_seed(31));
        let configs = server_config(tls_pem(&leaf, &ca).as_bytes()).expect("both configs");
        assert!(matches!(handshake_with(Arc::clone(&configs.public), &ca, None), Err(rustls::Error::NoCertificatesPresented)));
        assert_eq!(handshake_with(Arc::clone(&configs.public), &ca, Some(&client)).unwrap(), Some(client.sha256()));
        assert_eq!(handshake_with(Arc::clone(&configs.private), &ca, None).unwrap(), None, "the private face asks for none");
        assert_eq!(handshake_with(Arc::clone(&configs.private), &ca, Some(&client)).unwrap(), None, "nor reads one");
        for config in [&configs.public, &configs.private] {
            assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
            assert_eq!((config.max_early_data_size, config.send_tls13_tickets, config.session_storage.can_cache()), (0, 0, false));
        }

        let refused = |text: String| server_config(text.as_bytes()).err();
        let (cert, key) = (pem_block("CERTIFICATE", &leaf.cert_der), pem_block(KEY_LABEL, &leaf.key_pkcs8));
        assert_eq!(refused(format!("{cert}{key}")).as_deref(), Some("tls.pem: no issuer for client certificates"));
        let (real, added) = (pem_block("CERTIFICATE", &ca.cert_der), pem_block("CERTIFICATE", &Ca::new("another CA", key_seed(13)).cert_der));
        assert_eq!(refused(format!("{cert}{real}{added}{key}")).as_deref(), Some("tls.pem: more than one issuer for client certificates"));
        assert_eq!(refused(key.clone()).as_deref(), Some("tls.pem: no certificate"));
        assert_eq!(refused(cert.clone()).as_deref(), Some("tls.pem: no private key"));
        let not_a_ca = refused(format!("{cert}{}{key}", pem_block("CERTIFICATE", b"not a certificate"))).expect("refused");
        assert!(not_a_ca.starts_with("tls.pem: a CA certificate rustls refuses ("), "{not_a_ca}");
        let third = refused(format!("{cert}{real}{}{key}", pem_block("CERTIFICATE", b"not a certificate"))).expect("refused");
        assert!(third.starts_with("tls.pem: a CA certificate rustls refuses ("), "a block rustls refuses keeps its own text: {third}");
    }

    /// The messenger's config, from the same `tls.pem`: TLS 1.3 with a hybrid key exchange alone, HTTP/1.1 alone, no client
    /// certificate asked for, nothing resumed.
    #[test]
    fn the_messengers_config_takes_hybrid_clients_alone() {
        use crate::test_certs::{tls_pem, Ca};
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        use rustls::crypto::CryptoProvider;
        let ca = Ca::new("test relay CA", seed());
        let leaf = ca.leaf(1, &["ai-env-relay"], &[[10, 42, 0, 20]], seed());
        let configs = server_config(tls_pem(&leaf, &ca).as_bytes()).unwrap();
        let config = &configs.messenger;
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!((config.max_early_data_size, config.send_tls13_tickets, config.session_storage.can_cache()), (0, 0, false));

        let client = |kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>, protocol: &[u8]| {
            let mut client = client_on(CryptoProvider { kx_groups, ..default_provider() }, &ca, Some(&ca.client_leaf(2, "worker-a", seed())));
            client.alpn_protocols = vec![protocol.to_vec()];
            client
        };
        for group in ai_env_worker::tls::RELAY_KX {
            let (client, server) = handshaken(config, client(vec![*group], b"http/1.1")).expect("a hybrid group");
            assert_eq!(client.negotiated_key_exchange_group().unwrap().name(), group.name());
            assert_eq!(client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
            assert_eq!(client.alpn_protocol(), Some(&b"http/1.1"[..]));
            assert_eq!(client.peer_certificates().unwrap()[0].as_ref(), leaf.cert_der, "the faces' certificate");
            assert!(server.peer_certificates().is_none(), "it asks for none, and the client has one");
        }
        for group in [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1] {
            let refused = handshaken(config, client(vec![group], b"http/1.1")).err();
            assert_eq!(refused, Some(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)), "{:?}", group.name());
        }
        let refused = handshaken(config, client(ai_env_worker::tls::RELAY_KX.to_vec(), b"h2")).err();
        assert_eq!(refused, Some(rustls::Error::NoApplicationProtocol));

        // A client of TLS 1.2 (the tests' rustls has it, the relay's has not).
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(default_provider())).with_protocol_versions(&[&rustls::version::TLS12]).unwrap();
        let refused = handshaken(config, builder.with_root_certificates(roots).with_no_client_auth()).err();
        assert_eq!(refused, Some(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOfferedOrEnabled)));
    }

    /// Unit 45, the public face's verifier (LD-R61): `LeafOnly` reads no intermediate. A chain through a sub-CA, which the verifier
    /// it wraps accepts, is refused; a leaf under the CA passes, whatever follows it; and it asks for what that verifier
    /// asks for.
    #[test]
    fn the_client_verifier_reads_the_leaf_alone() {
        use rustls::server::danger::ClientCertVerifier as _;
        use crate::test_certs::Ca;
        use crate::test_keys::key_seed;
        let ca = Ca::new("test relay CA", key_seed(11));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let whole = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap();
        let only = LeafOnly(Arc::clone(&whole));
        let now = rustls_pki_types::UnixTime::since_unix_epoch(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap());

        let sub = ca.sub_ca(2, "a sub-CA", key_seed(13));
        let (under_sub, sub_der) = (CertificateDer::from(sub.client_leaf(3, "worker-a", key_seed(31)).cert_der), CertificateDer::from(sub.cert_der.clone()));
        whole.verify_client_cert(&under_sub, std::slice::from_ref(&sub_der), now).expect("a sound chain to the CA, for a verifier that reads it");
        let refused = only.verify_client_cert(&under_sub, std::slice::from_ref(&sub_der), now).expect_err("the leaf alone has no path");
        assert!(matches!(refused, rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)), "{refused:?}");

        let leaf = CertificateDer::from(ca.client_leaf(4, "worker-a", key_seed(31)).cert_der);
        let ca_der = CertificateDer::from(ca.cert_der.clone());
        only.verify_client_cert(&leaf, &[], now).expect("a leaf under the CA");
        only.verify_client_cert(&leaf, std::slice::from_ref(&ca_der), now).expect("whatever follows it");

        assert_eq!((only.offer_client_auth(), only.client_auth_mandatory(), only.requires_raw_public_keys()), (true, true, false));
        let names = |hints: &[rustls::DistinguishedName]| hints.iter().map(|n| n.as_ref().to_vec()).collect::<Vec<_>>();
        assert_eq!(names(only.root_hint_subjects()), names(whole.root_hint_subjects()));
        assert_eq!(names(only.root_hint_subjects()).len(), 1, "it names the CA");
        assert_eq!(only.supported_verify_schemes(), whole.supported_verify_schemes());
    }
}
