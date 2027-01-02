//! Token buckets, connection slots with their limits and bans by certificate, the private face's accept bucket, and sessions
//! (R-2, R-57, R-58, R-98 to R-104, R-112, R-136). Synchronous only (R-75, a `make lint` guard): nothing in this file awaits;
//! every map is a private field here, and every method returns owned values.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::config::Limits;
use crate::tls::Face;

/// One token, in the bucket's unit: a token a minute refills one unit a nanosecond, so every refill is exact.
const TOKEN: u128 = 60_000_000_000;
/// A session idle this long, with nothing in flight, is dropped (R-58).
const SESSION_IDLE: Duration = Duration::from_secs(600);
/// R-100: the public face remembers at most this many certificates. The relay's CA signs each of them, so nobody can make
/// new ones up.
pub const CERTS_MAX: usize = 1024;
/// R-112: a session's charged evictions are counted in a fixed window this long from the first of them.
const EVICTION_WINDOW: Duration = Duration::from_secs(600);

/// A token bucket.
pub struct TokenBucket {
    capacity: u128,
    per_min: u128,
    tokens: u128,
    last: Instant,
}

impl TokenBucket {
    /// `burst` tokens, refilled at `per_min` a minute.
    pub fn new(burst: u32, per_min: u32, now: Instant) -> TokenBucket {
        let capacity = u128::from(burst) * TOKEN;
        TokenBucket { capacity, per_min: u128::from(per_min), tokens: capacity, last: now }
    }

    /// Takes one token if there is one.
    pub fn take(&mut self, now: Instant) -> bool {
        self.take_n(1, now)
    }

    /// Takes `n` tokens if there are that many (R-107's bytes); else takes none.
    pub fn take_n(&mut self, n: u64, now: Instant) -> bool {
        self.refill(now);
        let need = u128::from(n) * TOKEN;
        if self.tokens >= need {
            self.tokens -= need;
            true
        } else {
            false
        }
    }

    /// Gives `n` tokens back (LD-R53's bytes), never above the burst.
    pub fn give_n(&mut self, n: u64) {
        self.tokens = self.tokens.saturating_add(u128::from(n) * TOKEN).min(self.capacity);
    }

    fn refill(&mut self, now: Instant) {
        if now > self.last {
            let credit = (now - self.last).as_nanos().saturating_mul(self.per_min);
            self.tokens = self.tokens.saturating_add(credit).min(self.capacity);
            self.last = now;
        }
    }

    fn full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= self.capacity
    }
}

/// Why a connection or a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Over the rate.
    RateLimited,
    /// Over the connection caps.
    TooManyConnections,
    /// Over the calls in flight.
    TooManyInFlight,
    /// Over the sessions.
    TooManySessions,
    /// The certificate is banned (R-98, R-99).
    Banned,
}

impl Refusal {
    /// The peer line's `reason` and the call line's `outcome` (R-64, R-66).
    pub(crate) fn word(self) -> &'static str {
        match self {
            Refusal::RateLimited => "rate_limited",
            Refusal::TooManyConnections => "too_many_connections",
            Refusal::TooManyInFlight | Refusal::TooManySessions => "too_many",
            Refusal::Banned => "banned",
        }
    }
}

/// A client certificate, by its SHA-256.
type Cert = [u8; 32];

/// One client certificate of the public face (R-2, R-98): its accept bucket, its live connections, its faults and ban, its
/// tunnels.
struct PerCert {
    bucket: TokenBucket,
    live: u32,
    /// Faults counted in the window that opened at `window_from` (R-98).
    faults: u32,
    window_from: Instant,
    banned_until: Option<Instant>,
    /// Its last connection, fault or end of a tunnel: a full map forgets the certificate that it did not see the longest (R-100).
    last_seen: Instant,
    /// Its live tunnels (`authenticated` less `tunnel_ended`) and its last tunnel's end: its faults then count nothing.
    tunnels: u32,
    last_tunnel_end: Option<Instant>,
}

impl PerCert {
    fn new(burst: u32, per_min: u32, now: Instant) -> PerCert {
        PerCert {
            bucket: TokenBucket::new(burst, per_min, now),
            live: 0,
            faults: 0,
            window_from: now,
            banned_until: None,
            last_seen: now,
            tunnels: 0,
            last_tunnel_end: None,
        }
    }

    fn banned(&self, now: Instant) -> bool {
        self.banned_until.is_some_and(|until| now < until)
    }

    /// R-98's exemption: a live tunnel, or one that ended less than `window` ago.
    fn exempt(&self, now: Instant, window: Duration) -> bool {
        self.tunnels > 0 || self.last_tunnel_end.is_some_and(|end| now < end + window)
    }

    fn window_open(&self, now: Instant, window: Duration) -> bool {
        self.faults > 0 && now < self.window_from + window
    }

    /// R-100's sweep keeps it.
    fn kept(&mut self, now: Instant, window: Duration) -> bool {
        self.live > 0 || !self.bucket.full(now) || self.banned(now) || self.window_open(now, window) || self.exempt(now, window)
    }
}

#[derive(Default)]
struct SlotState {
    per_cert: HashMap<Cert, PerCert>,
    /// The public face's connections whose TLS handshake is not done, the oldest first by their number, each with what
    /// tells it that its place is gone.
    unproven: BTreeMap<u64, CancellationToken>,
    next: u64,
    /// Those whose handshake is done.
    proven: u32,
    /// The public face's one accept bucket (every worker comes through the bastion), made at the face's first admission.
    public_bucket: Option<TokenBucket>,
    /// The connections that a limit ended before their handshake was done.
    refused_unproven: u64,
    private_live: u32,
    /// R-104: the private face's one accept bucket (every VM shares one address), made at the face's first admission.
    private_bucket: Option<TokenBucket>,
}

/// What a slot stands for.
enum Place {
    /// A public connection before its handshake is done: its number, and what tells it that its place is gone.
    Unproven(u64, CancellationToken),
    /// One of this certificate.
    Proven(Cert),
    /// A private one.
    Private,
}

/// A connection's slot, released on drop.
pub struct ConnSlot {
    state: Arc<Mutex<SlotState>>,
    limits: PublicLimits,
    place: Place,
}

impl ConnSlot {
    /// Cancelled when a newer connection takes the place of this one, which has not finished its handshake.
    pub(crate) fn displaced(&self) -> CancellationToken {
        match &self.place {
            Place::Unproven(_, displaced) => displaced.clone(),
            Place::Proven(_) | Place::Private => CancellationToken::new(),
        }
    }

    /// The handshake is done, and `cert` is the client's: from now on the slot is one of that certificate's, or it is
    /// refused (R-2, R-99): a ban in force first (one that passed is cleared here), then the certificate's bucket and its live
    /// count. The private face asks for no certificate and has no limit here.
    pub fn proven(&mut self, cert: Option<[u8; 32]>, now: tokio::time::Instant) -> Result<(), Refusal> {
        let Place::Unproven(number, _) = &self.place else { return Ok(()) };
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // Too late if its place went to another one in the meantime, and nobody gets here without a certificate.
        let (Some(_), Some(cert)) = (st.unproven.remove(number), cert) else { return Err(Refusal::TooManyConnections) };
        let l = self.limits;
        let Some(c) = l.of(&mut st, cert, now) else { return Err(Refusal::TooManyConnections) };
        c.last_seen = now;
        if c.banned(now) {
            return Err(Refusal::Banned);
        }
        c.banned_until = None;
        if !c.bucket.take(now) {
            return Err(Refusal::RateLimited);
        }
        if c.live >= l.per_cert {
            return Err(Refusal::TooManyConnections);
        }
        c.live += 1;
        st.proven += 1;
        drop(st);
        self.place = Place::Proven(cert);
        Ok(())
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match &self.place {
            // Nothing to give back when its place went to another one.
            Place::Unproven(number, _) => drop(st.unproven.remove(number)),
            Place::Proven(cert) => {
                st.proven = st.proven.saturating_sub(1);
                if let Some(c) = st.per_cert.get_mut(cert) {
                    c.live = c.live.saturating_sub(1);
                }
            }
            Place::Private => st.private_live = st.private_live.saturating_sub(1),
        }
    }
}

/// The public face's limits (R-2, R-98).
#[derive(Clone, Copy)]
struct PublicLimits {
    max: u32,
    unproven: u32,
    burst: u32,
    per_min: u32,
    per_cert: u32,
    cert_burst: u32,
    cert_per_min: u32,
    ban_faults: u32,
    ban_window: Duration,
    ban_for: Duration,
}

impl PublicLimits {
    /// `cert`'s entry, made when absent. A full map first forgets the certificate that it did not see the longest, of those
    /// without a connection; None when there is no such one (R-100).
    fn of<'a>(&self, st: &'a mut SlotState, cert: Cert, now: Instant) -> Option<&'a mut PerCert> {
        if !st.per_cert.contains_key(&cert) {
            if st.per_cert.len() >= CERTS_MAX {
                let unseen = st.per_cert.iter().filter(|(_, c)| c.live == 0 && c.tunnels == 0).min_by_key(|(_, c)| c.last_seen).map(|(k, _)| *k)?;
                st.per_cert.remove(&unseen);
            }
            st.per_cert.insert(cert, PerCert::new(self.cert_burst, self.cert_per_min, now));
        }
        st.per_cert.get_mut(&cert)
    }
}

/// The public face's slots, buckets and bans, and the private face's cap and bucket. All workers have the bastion's
/// address, so nothing is counted by address, and what one of them does is counted against its certificate alone.
pub struct Slots {
    state: Arc<Mutex<SlotState>>,
    public: PublicLimits,
    private_max: u32,
    private_burst: u32,
    private_per_min: u32,
}

impl Slots {
    /// The slots of R-2's, R-98's and R-104's limits.
    pub(crate) fn new(l: &Limits) -> Slots {
        let public = PublicLimits {
            max: l.public_conns_max,
            unproven: l.public_unproven_max,
            burst: l.public_accepts_burst,
            per_min: l.public_accepts_per_min,
            per_cert: l.cert_conns_max,
            cert_burst: l.cert_accepts_burst,
            cert_per_min: l.cert_accepts_per_min,
            ban_faults: l.ban_faults,
            ban_window: Duration::from_secs(u64::from(l.ban_window_s)),
            ban_for: Duration::from_secs(u64::from(l.ban_s)),
        };
        Slots { state: Arc::default(), public, private_max: l.private_conns_max, private_burst: l.private_accepts_burst, private_per_min: l.private_accepts_per_min }
    }

    /// A slot for a new connection on `face`, before its first TLS byte, or the refusal (R-2, R-104). Each face: its cap,
    /// then its one bucket. On the public face the cap refuses only when every place is one of a finished handshake:
    /// otherwise the new connection takes the place of the oldest that has not finished its own, as it does when there are
    /// `public_unproven_max` of these. So whoever knocks and says nothing keeps nobody out.
    pub fn admit(&self, face: Face, now: tokio::time::Instant) -> Result<ConnSlot, Refusal> {
        let mut oldest = None;
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let l = self.public;
        let place = match face {
            Face::Public => {
                if st.proven >= l.max {
                    st.refused_unproven += 1;
                    return Err(Refusal::TooManyConnections);
                }
                if !st.public_bucket.get_or_insert_with(|| TokenBucket::new(l.burst, l.per_min, now)).take(now) {
                    st.refused_unproven += 1;
                    return Err(Refusal::RateLimited);
                }
                if st.unproven.len() >= l.unproven.min(l.max - st.proven) as usize {
                    oldest = st.unproven.pop_first();
                    st.refused_unproven += 1;
                }
                let (number, displaced) = (st.next, CancellationToken::new());
                st.next += 1;
                st.unproven.insert(number, displaced.clone());
                Place::Unproven(number, displaced)
            }
            Face::Private => {
                if st.private_live >= self.private_max {
                    return Err(Refusal::TooManyConnections);
                }
                let (burst, per_min) = (self.private_burst, self.private_per_min);
                if !st.private_bucket.get_or_insert_with(|| TokenBucket::new(burst, per_min, now)).take(now) {
                    return Err(Refusal::RateLimited);
                }
                st.private_live += 1;
                Place::Private
            }
        };
        drop(st);
        if let Some((_, displaced)) = oldest {
            displaced.cancel();
        }
        Ok(ConnSlot { state: Arc::clone(&self.state), limits: l, place })
    }

    /// One fault of `cert`'s holder (R-98, R-102); true when it started a ban. A certificate with a live tunnel, or whose
    /// last tunnel ended less than `ban_window_s` ago, counts nothing; a banned one gains nothing; else the fault is counted
    /// in its window (a window past `ban_window_s` restarts), and `ban_faults` of them ban it for `ban_s`.
    pub fn fault(&self, cert: [u8; 32], now: tokio::time::Instant) -> bool {
        let l = self.public;
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(c) = l.of(&mut st, cert, now) else { return false };
        c.last_seen = now;
        if c.exempt(now, l.ban_window) || c.banned(now) {
            return false;
        }
        if c.faults == 0 || now >= c.window_from + l.ban_window {
            c.window_from = now;
            c.faults = 0;
        }
        c.faults += 1;
        if c.faults >= l.ban_faults {
            c.banned_until = Some(now + l.ban_for);
            c.faults = 0;
            return true;
        }
        false
    }

    /// R-98: a tunnel of `cert` authenticated (`AuthOk`).
    pub fn authenticated(&self, cert: [u8; 32], now: tokio::time::Instant) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = self.public.of(&mut st, cert, now) {
            c.tunnels += 1;
        }
    }

    /// R-98: a tunnel of `cert` ended: one tunnel fewer, and the end stamped.
    pub fn tunnel_ended(&self, cert: [u8; 32], now: tokio::time::Instant) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = self.public.of(&mut st, cert, now) {
            c.tunnels = c.tunnels.saturating_sub(1);
            c.last_tunnel_end = Some(now);
            c.last_seen = now;
        }
    }

    /// The public connections that a limit ended before their handshake was done, since the start: a flood through the
    /// bastion shows here, and nowhere else by its number.
    pub(crate) fn refused_unproven(&self) -> u64 {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).refused_unproven
    }

    /// R-100: forgets every certificate with no live connection, a full bucket, no ban in force, no open window, no live
    /// tunnel and no tunnel end within `ban_window_s`.
    pub(crate) fn sweep(&self, now: Instant) {
        let window = self.public.ban_window;
        self.state.lock().unwrap_or_else(PoisonError::into_inner).per_cert.retain(|_, c| c.kept(now, window));
    }

    /// Whether `cert` is remembered (the unit tests).
    #[cfg(test)]
    fn holds(&self, cert: Cert) -> bool {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).per_cert.contains_key(&cert)
    }

    /// How many certificates are (the unit tests).
    #[cfg(test)]
    fn certs(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).per_cert.len()
    }
}

/// A call's in-flight permit.
pub struct SessionPass {
    in_flight: Arc<AtomicU32>,
}

impl Drop for SessionPass {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Slot {
    /// The token signer that made it, whose share of the sessions it counts in and whose tokens alone enter it (R-136).
    signer: String,
    bucket: TokenBucket,
    in_flight: Arc<AtomicU32>,
    last_used: Instant,
    /// R-112: charged evictions in the window that opened at the first of them.
    evictions: u32,
    evicted_from: Option<Instant>,
}

impl Slot {
    fn window_open(&self, now: Instant) -> bool {
        self.evicted_from.is_some_and(|from| now < from + EVICTION_WINDOW)
    }
}

/// The private face's sessions.
pub struct Sessions {
    map: DashMap<String, Slot>,
    /// R-136: the slots each token signer holds. Taken only while one of `map`'s shards is held, never the other way
    /// round, so the two maps cannot deadlock.
    per_signer: DashMap<String, u32>,
    burst: u32,
    per_min: u32,
    calls_per_session: u32,
    sessions_max: usize,
    sessions_per_signer: u32,
    evictions_max: u32,
}

impl Sessions {
    /// The sessions of R-57's, R-112's and R-136's limits.
    pub(crate) fn new(l: &Limits) -> Sessions {
        Sessions {
            map: DashMap::new(),
            per_signer: DashMap::new(),
            burst: l.session_burst,
            per_min: l.session_per_min,
            calls_per_session: l.calls_per_session,
            sessions_max: l.sessions_max as usize,
            sessions_per_signer: l.sessions_per_signer,
            evictions_max: l.session_evictions_per_10min,
        }
    }

    /// One request of a session of the token signer `signer_id`: a new session within `sessions_max` and the signer's
    /// share, a held one only for the signer that made it (R-136), the bucket, then for a Call its evictions (R-112) and
    /// its in-flight permit (R-57).
    pub fn enter(&self, session_id: &str, signer_id: &str, call: bool, now: tokio::time::Instant) -> Result<Option<SessionPass>, Refusal> {
        if !self.map.contains_key(session_id) && self.map.len() >= self.sessions_max {
            return Err(Refusal::TooManySessions);
        }
        let mut slot = match self.map.entry(session_id.to_string()) {
            // Workers see a session's id: another signer's token naming it takes nothing from its bucket, charges it no
            // eviction and keeps it no longer.
            Entry::Occupied(held) if held.get().signer != signer_id => return Err(Refusal::TooManySessions),
            Entry::Occupied(held) => held.into_ref(),
            Entry::Vacant(new) => {
                self.count_new(signer_id)?;
                new.insert(Slot {
                    signer: signer_id.to_string(),
                    bucket: TokenBucket::new(self.burst, self.per_min, now),
                    in_flight: Arc::new(AtomicU32::new(0)),
                    last_used: now,
                    evictions: 0,
                    evicted_from: None,
                })
            }
        };
        if !slot.bucket.take(now) {
            return Err(Refusal::RateLimited);
        }
        slot.last_used = now;
        if !call {
            return Ok(None);
        }
        // R-112: a session past its evictions makes no new call until its window ends; its lists go on.
        if slot.evictions >= self.evictions_max && slot.window_open(now) {
            return Err(Refusal::RateLimited);
        }
        if slot.in_flight.load(Ordering::SeqCst) >= self.calls_per_session {
            return Err(Refusal::TooManyInFlight);
        }
        slot.in_flight.fetch_add(1, Ordering::SeqCst);
        Ok(Some(SessionPass { in_flight: Arc::clone(&slot.in_flight) }))
    }

    /// R-136: one more session of `signer_id`, unless it holds its share: one key cannot fill `sessions_max`.
    fn count_new(&self, signer_id: &str) -> Result<(), Refusal> {
        let mut held = self.per_signer.entry(signer_id.to_string()).or_insert(0);
        if *held >= self.sessions_per_signer {
            return Err(Refusal::TooManySessions);
        }
        *held += 1;
        Ok(())
    }

    /// R-136: one session of `signer_id` less; a signer that holds none is forgotten.
    fn count_gone(&self, signer_id: &str) {
        if let Some(mut held) = self.per_signer.get_mut(signer_id) {
            *held = held.saturating_sub(1);
        }
        self.per_signer.remove_if(signer_id, |_, held| *held == 0);
    }

    /// R-112: one charged eviction of the session's calls. The first opens a fixed 600 s window; the session's
    /// `session_evictions_per_10min`-th in it refuses its new calls until the window ends.
    pub fn evicted(&self, session_id: &str, now: tokio::time::Instant) {
        if let Some(mut slot) = self.map.get_mut(session_id) {
            if !slot.window_open(now) {
                slot.evicted_from = Some(now);
                slot.evictions = 0;
            }
            slot.evictions = slot.evictions.saturating_add(1);
        }
    }

    /// Drops sessions idle for 600 s with nothing in flight and no eviction window open (R-58, R-112), each signer's share
    /// with them (R-136).
    pub fn sweep(&self, now: tokio::time::Instant) {
        self.map.retain(|_, s| {
            let keep = s.in_flight.load(Ordering::SeqCst) > 0 || now.saturating_duration_since(s.last_used) < SESSION_IDLE || s.window_open(now);
            if !keep {
                self.count_gone(&s.signer);
            }
            keep
        });
    }

    /// How many sessions are kept (the status line).
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unit 21 (virtual time: every instant is given, none is waited for).
    #[test]
    fn a_token_bucket_refills_at_its_rate() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(20, 20, t0);
        assert!((0..20).all(|_| b.take(t0)), "the burst");
        assert!(!b.take(t0), "the 21st");
        let t3 = t0 + Duration::from_secs(3);
        assert!(b.take(t3), "3 s at 20 a minute is one token");
        assert!(!b.take(t3));
        let hour = t3 + Duration::from_secs(3600);
        assert!((0..20).all(|_| b.take(hour)));
        assert!(!b.take(hour), "never above the burst after an idle hour");

        // R-107's bytes: n tokens at once, or none.
        let mut bytes = TokenBucket::new(1000, 600, t0);
        assert!(bytes.take_n(600, t0));
        assert!(!bytes.take_n(401, t0), "short: nothing taken");
        assert!(bytes.take_n(400, t0), "the 400 left are all there");
        assert!(!bytes.take_n(1, t0));
        assert!(bytes.take_n(10, t0 + Duration::from_secs(1)), "600 a minute is 10 a second");
        assert!(!bytes.take_n(1, t0 + Duration::from_secs(1)));
    }

    /// LD-R53: tokens given back come out again, up to the burst and never above it, at the instant they are given as
    /// after any refill.
    #[test]
    fn tokens_given_back_never_pass_the_burst() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(1000, 600, t0);
        assert!(b.take_n(700, t0));
        b.give_n(200);
        assert!(b.take_n(500, t0), "the 300 left and the 200 back");
        assert!(!b.take_n(1, t0));
        b.give_n(1000);
        b.give_n(1);
        assert!(!b.take_n(1001, t0), "a full bucket given one more holds its burst");
        assert!(b.take_n(1000, t0), "and all of it");
        b.give_n(u64::MAX);
        assert!(!b.take_n(1001, t0), "the most anyone can give");
        assert!(b.take_n(999, t0));
        let t1 = t0 + Duration::from_secs(1);
        b.give_n(5);
        assert!(b.take_n(16, t1), "the 1 left, the 5 back and a second's 10");
        assert!(!b.take_n(1, t1));
        // Given back, then refilled: the refill stops at the burst too.
        let hour = t1 + Duration::from_secs(3600);
        b.give_n(1000);
        assert!(!b.take_n(1001, hour));
        assert!(b.take_n(1000, hour));
    }

    /// A certificate of its own for each number.
    fn cert(n: usize) -> Cert {
        let mut cert = [0xa5; 32];
        cert[..8].copy_from_slice(&n.to_be_bytes());
        cert
    }

    /// A connection of `cert` from its accept to the end of its handshake.
    fn connect(slots: &Slots, cert: Cert, now: Instant) -> Result<ConnSlot, Refusal> {
        let mut slot = slots.admit(Face::Public, now)?;
        slot.proven(Some(cert), now)?;
        Ok(slot)
    }

    /// Limits under which the face's own bucket refuses nothing.
    fn wide() -> Limits {
        Limits { public_accepts_burst: 1000, public_accepts_per_min: 6000, ..Limits::default() }
    }

    /// Unit 22 (R-99 amended): one certificate's connections: the ban comes before its bucket, and that before its live
    /// count. Another certificate behind the same bastion is not touched by any of it, nor by how many workers there are.
    #[test]
    fn a_certificates_connections_are_its_own() {
        let l = Limits::default();
        assert_eq!((l.cert_conns_max, l.cert_accepts_burst, l.cert_accepts_per_min), (4, 20, 20));
        let slots = Slots::new(&wide());
        let now = Instant::now();
        let refused = |c: usize, now: Instant| connect(&slots, cert(c), now).err();
        let mut held: Vec<ConnSlot> = (0..4).map(|_| connect(&slots, cert(1), now).expect("four of one certificate")).collect();
        assert_eq!(refused(1, now), Some(Refusal::TooManyConnections), "the fifth");
        held.pop();
        held.push(connect(&slots, cert(1), now).expect("one released, the next admitted"));
        // The ninth worker and more, all from the bastion's one address.
        let others: Vec<ConnSlot> = (2..=20).map(|c| connect(&slots, cert(c), now).expect("another worker")).collect();
        for _ in 0..14 {
            assert_eq!(refused(1, now), Some(Refusal::TooManyConnections), "the live count, a token each");
        }
        assert_eq!(refused(1, now), Some(Refusal::RateLimited), "its bucket is empty");
        assert_eq!(refused(2, now), None, "another one's is not");
        assert_eq!(refused(1, now + Duration::from_secs(3)), Some(Refusal::TooManyConnections), "20 a minute: one token back after 3 s");
        assert!(!(0..19).any(|_| slots.fault(cert(1), now)));
        assert!(slots.fault(cert(1), now), "the 20th fault bans");
        assert_eq!(refused(1, now), Some(Refusal::Banned), "the ban before the bucket and the live count");
        assert_eq!(refused(2, now), None, "a good one beside it");
        assert_eq!(slots.refused_unproven(), 0, "all of these proved their certificate");
        drop((held, others));
        // A place without a certificate on the public face is refused, on the private one that is as it should be.
        assert_eq!(slots.admit(Face::Public, now).expect("a place").proven(None, now), Err(Refusal::TooManyConnections));
        assert_eq!(slots.admit(Face::Private, now).expect("a place").proven(None, now), Ok(()));
        let st = slots.state.lock().unwrap();
        assert_eq!((st.proven, st.unproven.len(), st.private_live), (0, 0, 0), "every place was given back");
    }

    /// The public face's places before the handshake: the 13th connection takes the place of the oldest, which hears of it,
    /// and an honest one that finishes keeps its own, whatever comes after it.
    #[test]
    fn a_new_connection_takes_the_place_of_the_oldest_unproven_one() {
        assert_eq!((Limits::default().public_conns_max, Limits::default().public_unproven_max), (56, 12));
        let slots = Slots::new(&wide());
        let now = Instant::now();
        let mut slow: Vec<ConnSlot> = (0..12).map(|_| slots.admit(Face::Public, now).expect("twelve say nothing")).collect();
        let mut honest = slots.admit(Face::Public, now).expect("the 13th");
        assert!(slow[0].displaced().is_cancelled() && !slow[1].displaced().is_cancelled() && !honest.displaced().is_cancelled(), "the oldest alone");
        assert_eq!(slow[0].proven(Some(cert(1)), now), Err(Refusal::TooManyConnections), "too late");
        assert_eq!(slots.refused_unproven(), 1);
        honest.proven(Some(cert(2)), now).expect("in time");
        for _ in 0..12 {
            slow.push(slots.admit(Face::Public, now).expect("a place"));
        }
        assert!(slow[1..12].iter().all(|s| s.displaced().is_cancelled()) && slow[12..].iter().all(|s| !s.displaced().is_cancelled()), "one after the other, the oldest first");
        assert!(!honest.displaced().is_cancelled(), "its handshake is done");
        assert_eq!(slots.refused_unproven(), 12);
        // A displaced one that goes gives nothing back: its place is another's.
        slow.drain(..12);
        let counts = |slots: &Slots| {
            let st = slots.state.lock().unwrap();
            (st.unproven.len(), st.proven)
        };
        assert_eq!(counts(&slots), (12, 1));
        drop(slow);
        drop(honest);
        assert_eq!(counts(&slots), (0, 0));
    }

    /// The public face's cap: 56 with a finished handshake close it, before its bucket. Fewer leave room for new ones: who
    /// has not finished never keeps a place that a new one needs.
    #[test]
    fn only_finished_handshakes_fill_the_public_face() {
        let slots = Slots::new(&Limits { public_conns_max: 6, public_unproven_max: 4, public_accepts_burst: 13, ..Limits::default() });
        let now = Instant::now();
        let silent: Vec<ConnSlot> = (0..4).map(|_| slots.admit(Face::Public, now).expect("a place")).collect();
        let mut proven: Vec<ConnSlot> = (0..5).map(|c| connect(&slots, cert(c), now).expect("a place")).collect();
        assert_eq!(silent.iter().map(|s| s.displaced().is_cancelled()).collect::<Vec<_>>(), [true, true, true, false], "five of six places: one is left for the unproven");
        let last = slots.admit(Face::Public, now).expect("the sixth place");
        assert!(silent[3].displaced().is_cancelled() && !last.displaced().is_cancelled());
        proven.push(connect(&slots, cert(5), now).expect("it goes to the newest"));
        assert!(last.displaced().is_cancelled());
        let before = slots.refused_unproven();
        for _ in 0..5 {
            assert_eq!(slots.admit(Face::Public, now).err(), Some(Refusal::TooManyConnections), "six of six");
        }
        assert_eq!(slots.refused_unproven(), before + 5);
        proven.pop();
        for _ in 0..2 {
            drop(slots.admit(Face::Public, now).expect("the refused ones took nothing of the bucket"));
        }
        assert_eq!(slots.admit(Face::Public, now).err(), Some(Refusal::RateLimited), "a burst of 13");
        assert_eq!(slots.refused_unproven(), before + 6);
    }

    /// The public face's one bucket: a burst of 40, then 20 a second, whoever they are. One more is refused, and what runs
    /// is not touched.
    #[test]
    fn the_public_accept_bucket_is_one_for_the_face() {
        let l = Limits::default();
        assert_eq!((l.public_accepts_burst, l.public_accepts_per_min), (40, 1200));
        let slots = Slots::new(&l);
        let t0 = Instant::now();
        let runs = connect(&slots, cert(1), t0).expect("a worker");
        for _ in 0..39 {
            drop(slots.admit(Face::Public, t0).expect("the burst"));
        }
        for s in 1..=10u64 {
            let at = t0 + Duration::from_secs(s);
            for n in 0..20 {
                drop(slots.admit(Face::Public, at).unwrap_or_else(|r| panic!("{n} of second {s}: {r:?}")));
            }
            assert_eq!(slots.admit(Face::Public, at).err(), Some(Refusal::RateLimited), "the 21st of second {s}");
        }
        assert_eq!(slots.refused_unproven(), 10);
        assert!(!runs.displaced().is_cancelled());
        let st = slots.state.lock().unwrap();
        assert_eq!((st.proven, st.per_cert[&cert(1)].live), (1, 1), "the worker's connection stands");
    }

    /// Unit 39 (R-98, R-99, R-100; explicit instants).
    #[test]
    fn a_certificate_is_banned_at_its_threshold_and_freed_after_its_ban() {
        let l = Limits { cert_accepts_burst: 1000, cert_accepts_per_min: 6000, ..wide() };
        let (window, ban) = (Duration::from_secs(u64::from(l.ban_window_s)), Duration::from_secs(u64::from(l.ban_s)));
        assert_eq!((l.ban_faults, window, ban), (20, Duration::from_secs(600), Duration::from_secs(900)));
        let slots = Slots::new(&l);
        let t0 = Instant::now();
        let (a, other) = (cert(1), cert(2));
        for i in 0..19 {
            assert!(!slots.fault(a, t0 + Duration::from_secs(i)), "fault {i}");
        }
        drop(connect(&slots, a, t0 + Duration::from_secs(19)).expect("19 faults: admitted"));
        let banned_at = t0 + Duration::from_secs(20);
        assert!(slots.fault(a, banned_at), "the 20th starts the ban");
        assert_eq!(connect(&slots, a, banned_at).err(), Some(Refusal::Banned));
        assert!(!slots.fault(a, banned_at + Duration::from_secs(1)), "a banned one gains nothing");
        assert!(connect(&slots, other, banned_at).is_ok(), "another certificate unaffected");
        assert_eq!(connect(&slots, a, banned_at + ban - Duration::from_millis(1)).err(), Some(Refusal::Banned), "until ban_s");
        let freed = banned_at + ban;
        drop(connect(&slots, a, freed).expect("ban_s later: admitted"));
        // The window is new: 19 faults do not ban, the 20th does.
        assert!(!(0..19).any(|i| slots.fault(a, freed + Duration::from_millis(i))));
        assert!(slots.fault(a, freed + Duration::from_millis(19)));
        // Nothing of it outlives the relay: what it knows is in this process alone.
        assert!(connect(&Slots::new(&l), a, freed + Duration::from_millis(19)).is_ok(), "a restarted relay bans nobody");

        // Faults spread over more than ban_window_s never ban: each window restarts at its first fault.
        let spread = cert(3);
        let mut t = t0;
        for i in 0..60 {
            assert!(!slots.fault(spread, t), "fault {i}");
            // 19 in each window, the next one 600 s after the window's first.
            t += if i % 19 == 18 { window - Duration::from_secs(18) } else { Duration::from_secs(1) };
        }
        assert!(connect(&slots, spread, t).is_ok());

        // The sweep keeps a banned entry and an open window, and drops an idle full one.
        let s = Slots::new(&l);
        let (banned, open, idle) = (cert(20), cert(21), cert(22));
        for _ in 0..20 {
            s.fault(banned, t0);
        }
        s.fault(open, t0);
        drop(connect(&s, idle, t0).unwrap());
        let later = t0 + Duration::from_secs(300);
        s.sweep(later);
        assert!(s.holds(banned) && s.holds(open), "a ban in force and an open window are kept");
        assert!(!s.holds(idle), "an idle one whose bucket refilled is forgotten");
        s.sweep(t0 + ban + Duration::from_secs(1));
        assert!(!s.holds(banned) && !s.holds(open), "ban and window over: forgotten");

        // R-98's exemption: a certificate with a live tunnel, and one whose tunnel ended 599 s before, fault 25 times
        // unbanned; 601 s after the end, 20 faults ban it.
        let s = Slots::new(&l);
        let (live, ended) = (cert(30), cert(31));
        s.authenticated(live, t0);
        s.authenticated(ended, t0);
        s.tunnel_ended(ended, t0);
        assert!(!(0..25).any(|_| s.fault(live, t0 + Duration::from_secs(10))), "a certificate with a live tunnel is never banned");
        assert!(!(0..25).any(|_| s.fault(ended, t0 + Duration::from_secs(599))), "599 s after its tunnel's end");
        assert!(connect(&s, live, t0 + Duration::from_secs(10)).is_ok() && connect(&s, ended, t0 + Duration::from_secs(599)).is_ok());
        let after = t0 + Duration::from_secs(601);
        assert!(!(0..19).any(|_| s.fault(ended, after)));
        assert!(s.fault(ended, after), "601 s after the end: the 20th fault bans");
        assert_eq!(connect(&s, ended, after).err(), Some(Refusal::Banned));
        s.sweep(t0 + Duration::from_secs(400));
        assert!(s.holds(live), "a live tunnel's entry is kept");
    }

    /// Unit 40 (R-100): a full map forgets the certificate that it did not see the longest, banned or not, and never one
    /// with a connection or a tunnel.
    #[test]
    fn the_remembered_certificates_are_capped_and_the_longest_unseen_goes() {
        let slots = Slots::new(&Limits { public_accepts_burst: 1000, public_accepts_per_min: 6000, ..Limits::default() });
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let connected = connect(&slots, cert(0), at(0)).expect("a connection");
        slots.authenticated(cert(1), at(0));
        for _ in 0..20 {
            slots.fault(cert(2), at(1));
        }
        for c in 3..CERTS_MAX {
            slots.fault(cert(c), at(c as u64));
        }
        slots.fault(cert(3), at(5_000));
        assert_eq!(slots.certs(), CERTS_MAX);
        drop(connect(&slots, cert(CERTS_MAX), at(5_001)).expect("a new one"));
        assert_eq!(slots.certs(), CERTS_MAX, "the map stays at 1024");
        let held = |c: usize| slots.holds(cert(c));
        assert!(held(CERTS_MAX) && !held(2), "the oldest without a connection went");
        assert!(held(0) && held(1), "a connection's and a tunnel's stay, however old");
        slots.fault(cert(CERTS_MAX + 1), at(5_002));
        assert!(held(3) && !held(4), "the one seen again stays, the next oldest went");
        assert_eq!(connect(&slots, cert(0), at(5_003)).err(), None);
        drop(connected);
        // The oldest connection of all, whose tunnel ended last: it was seen last, so it stays, and with it what spares its
        // faults after a tunnel.
        slots.tunnel_ended(cert(1), at(6_000));
        slots.fault(cert(CERTS_MAX + 2), at(6_001));
        assert!(held(1) && !held(5), "the next oldest went");
        assert!(!(0..25).any(|_| slots.fault(cert(1), at(6_002))), "2 s after its tunnel's end");
    }

    /// Unit 41 (R-104: one bucket for the face, behind its cap).
    #[test]
    fn the_private_accept_bucket_is_one_for_the_face() {
        let l = Limits::default();
        assert_eq!((l.private_accepts_burst, l.private_accepts_per_min), (64, 120));
        let slots = Slots::new(&l);
        let t0 = Instant::now();
        for _ in 0..64 {
            drop(slots.admit(Face::Private, t0).expect("the face's burst"));
        }
        assert_eq!(slots.admit(Face::Private, t0).err(), Some(Refusal::RateLimited), "the 65th");
        let half = t0 + Duration::from_millis(500);
        drop(slots.admit(Face::Private, half).expect("120 a minute: one token back 0.5 s later"));
        assert_eq!(slots.admit(Face::Private, half).err(), Some(Refusal::RateLimited));
        // The public face's bucket is untouched, and its count of a flood too.
        for _ in 0..40 {
            drop(slots.admit(Face::Public, t0).expect("the public burst"));
        }
        assert_eq!((slots.certs(), slots.refused_unproven()), (0, 0));

        // R-104's order: the face's cap before its bucket, so connections refused at the cap burn none of its tokens.
        let capped = Slots::new(&Limits { private_conns_max: 1, private_accepts_burst: 2, ..Limits::default() });
        let only = capped.admit(Face::Private, t0).expect("the face's one slot");
        for _ in 0..2 {
            assert_eq!(capped.admit(Face::Private, t0).err(), Some(Refusal::TooManyConnections), "the cap, not the bucket");
        }
        drop(only);
        assert!(capped.admit(Face::Private, t0).is_ok(), "the slot released, the burst's second token still there");
    }

    /// Unit 42 (R-112).
    #[test]
    fn a_session_past_its_evictions_is_refused_its_calls() {
        let l = Limits::default();
        assert_eq!(l.session_evictions_per_10min, 3);
        let s = Sessions::new(&l);
        let t0 = Instant::now();
        drop(s.enter("s1", "mac", true, t0).unwrap());
        s.evicted("s1", t0);
        s.evicted("s1", t0 + Duration::from_secs(100));
        drop(s.enter("s1", "mac", true, t0 + Duration::from_secs(101)).expect("two evictions: calls go on"));
        s.evicted("s1", t0 + Duration::from_secs(200));
        assert_eq!(s.enter("s1", "mac", true, t0 + Duration::from_secs(201)).err(), Some(Refusal::RateLimited), "the third: calls refused");
        assert!(s.enter("s1", "mac", false, t0 + Duration::from_secs(202)).is_ok(), "a list is not refused");
        assert!(s.enter("s2", "mac", true, t0 + Duration::from_secs(203)).is_ok(), "another session unaffected");
        assert_eq!(s.enter("s1", "mac", true, t0 + Duration::from_secs(599)).err(), Some(Refusal::RateLimited), "until the window ends");
        drop(s.enter("s1", "mac", true, t0 + Duration::from_secs(600)).expect("600 s after the first eviction"));
        // A new window opens at the next eviction.
        s.evicted("s1", t0 + Duration::from_secs(700));
        drop(s.enter("s1", "mac", true, t0 + Duration::from_secs(701)).expect("one eviction in the new window"));
        // A session idle past 600 s whose eviction window is still open keeps its count through the sweep.
        let w = Sessions::new(&l);
        drop(w.enter("s3", "mac", true, t0).unwrap());
        for i in 0..3 {
            w.evicted("s3", t0 + Duration::from_secs(100 + i));
        }
        w.sweep(t0 + Duration::from_secs(650));
        assert_eq!(w.len(), 1, "idle 650 s, its window open until 700 s: kept");
        assert_eq!(w.enter("s3", "mac", true, t0 + Duration::from_secs(650)).err(), Some(Refusal::RateLimited));
        w.sweep(t0 + Duration::from_secs(650) + SESSION_IDLE);
        assert_eq!(w.len(), 0, "idle again and its window over: dropped");
    }

    #[test]
    fn sessions_bound_their_rate_and_their_calls() {
        let l = Limits { calls_per_session: 2, session_burst: 5, sessions_max: 2, ..Limits::default() };
        let s = Sessions::new(&l);
        let now = Instant::now();
        let p1 = s.enter("s1", "mac", true, now).unwrap().expect("a pass");
        let _p2 = s.enter("s1", "mac", true, now).unwrap().expect("a pass");
        assert_eq!(s.enter("s1", "mac", true, now).err(), Some(Refusal::TooManyInFlight));
        drop(p1);
        assert!(s.enter("s1", "mac", true, now).is_ok());
        assert!(s.enter("s1", "mac", false, now).is_ok(), "the fifth request of the burst");
        assert_eq!(s.enter("s1", "mac", false, now).err(), Some(Refusal::RateLimited), "the sixth");
        assert!(s.enter("s2", "mac", false, now).is_ok());
        assert_eq!(s.enter("s3", "mac", false, now).err(), Some(Refusal::TooManySessions));
        s.sweep(now + SESSION_IDLE);
        assert_eq!(s.len(), 1, "s2 idle with nothing in flight is dropped; s1 keeps its calls");
    }

    /// Unit 47 (R-136): a new session of a signer that holds its share is refused, before it holds any state; its own
    /// sessions go on, another signer's are admitted, `sessions_max` still binds them all, another signer's token enters
    /// no session it did not make, and the sweep gives the share back.
    #[test]
    fn one_signer_holds_at_most_its_share_of_the_sessions() {
        assert_eq!(Limits::default().sessions_per_signer, 256);
        let l = Limits { sessions_per_signer: 2, sessions_max: 5, ..Limits::default() };
        let s = Sessions::new(&l);
        let now = Instant::now();
        assert!(s.enter("a1", "mac-a", false, now).is_ok() && s.enter("a2", "mac-a", true, now).is_ok());
        assert_eq!(s.enter("a3", "mac-a", false, now).err(), Some(Refusal::TooManySessions), "the third, a list");
        assert_eq!(s.enter("a3", "mac-a", true, now).err(), Some(Refusal::TooManySessions), "the third, a call");
        assert_eq!(s.len(), 2, "a refused session holds no state");
        assert!(s.enter("a1", "mac-a", false, now).is_ok(), "a session it holds goes on");
        assert!(s.enter("a2", "mac-a", false, now).is_ok());
        assert!(s.enter("b1", "mac-b", false, now).is_ok() && s.enter("b2", "mac-b", false, now).is_ok(), "another signer's share is its own");
        assert_eq!(s.enter("b3", "mac-b", false, now).err(), Some(Refusal::TooManySessions));
        assert!(s.enter("c1", "mac-c", false, now).is_ok());
        assert_eq!(s.enter("c2", "mac-c", false, now).err(), Some(Refusal::TooManySessions), "sessions_max, whatever the share");
        assert_eq!(s.len(), 5);
        // A session is the signer's that made it: another's token in it is refused, on both calls, and makes nothing new.
        assert_eq!(s.enter("c1", "mac-a", false, now).err(), Some(Refusal::TooManySessions), "another's session, a list");
        assert_eq!(s.enter("c1", "mac-a", true, now).err(), Some(Refusal::TooManySessions), "another's session, a call");
        assert_eq!(s.per_signer.get("mac-a").map(|n| *n), Some(2));
        assert_eq!(s.per_signer.get("mac-c").map(|n| *n), Some(1));
        // It takes nothing from that session's bucket and keeps it no longer.
        let one = Sessions::new(&Limits { session_burst: 2, ..Limits::default() });
        assert!(one.enter("b1", "mac-b", false, now).is_ok());
        for _ in 0..5 {
            assert_eq!(one.enter("b1", "mac-a", false, now).err(), Some(Refusal::TooManySessions));
        }
        assert!(one.enter("b1", "mac-b", false, now).is_ok(), "the second of its burst is still its own");
        assert_eq!(one.enter("b1", "mac-b", false, now).err(), Some(Refusal::RateLimited));
        assert_eq!(one.enter("b1", "mac-a", false, now + SESSION_IDLE - Duration::from_secs(1)).err(), Some(Refusal::TooManySessions));
        one.sweep(now + SESSION_IDLE);
        assert_eq!(one.len(), 0, "idle since its own signer's last request");
        // The sweep gives a share back, and only what it dropped: a call in flight keeps its session, and its count.
        let later = now + SESSION_IDLE;
        let held = s.enter("a2", "mac-a", true, now).unwrap().expect("a pass");
        s.sweep(later);
        assert_eq!(s.len(), 1, "a2 alone, its call in flight");
        assert_eq!(s.per_signer.get("mac-a").map(|n| *n), Some(1));
        assert!(s.per_signer.get("mac-b").is_none() && s.per_signer.get("mac-c").is_none(), "a signer with no session is forgotten");
        assert!(s.enter("a3", "mac-a", false, later).is_ok(), "room again");
        assert_eq!(s.enter("a4", "mac-a", false, later).err(), Some(Refusal::TooManySessions), "a2 and a3");
        drop(held);
        let last = later + SESSION_IDLE;
        s.sweep(last);
        assert_eq!(s.len(), 0);
        assert!(s.per_signer.is_empty(), "nothing is left of any signer");
        assert!(s.enter("a5", "mac-a", false, last).is_ok() && s.enter("a6", "mac-a", false, last).is_ok());

        // Threads racing for one signer's share get exactly it, and the count stays the map's with a sweep racing them.
        let racing = Sessions::new(&Limits { sessions_per_signer: 10, sessions_max: 4096, ..Limits::default() });
        let attempts = |t: u32| (0..100).filter(|i| racing.enter(&format!("r{t}-{i}"), "mac-r", false, now).is_ok()).count();
        let admitted: usize = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8).map(|t| scope.spawn(move || attempts(t))).collect();
            threads.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert_eq!(admitted, 10, "exactly its share");
        let swept = Sessions::new(&Limits { sessions_per_signer: 2000, sessions_max: 4096, ..Limits::default() });
        std::thread::scope(|scope| {
            for t in 0..4u32 {
                let swept = &swept;
                scope.spawn(move || (0..200).for_each(|i| drop(swept.enter(&format!("s{t}-{i}"), "mac-s", false, now))));
            }
            let swept = &swept;
            scope.spawn(move || (0..50).for_each(|_| swept.sweep(now + SESSION_IDLE)));
        });
        let held = swept.per_signer.get("mac-s").map_or(0, |n| *n) as usize;
        assert_eq!(held, swept.len(), "the count is the map's");
    }
}
