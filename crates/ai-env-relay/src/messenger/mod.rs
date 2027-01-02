//! The messenger: agents write to each other through the relay, each with a token of its own (`ai-env-messenger`).
//!
//! It is a third face of the same process, with its own port, limits and share of memory, and it takes nothing of the
//! other two: a fault here refuses messages, never a call to a data source. Every message is in S3 and in DynamoDB
//! before its sender hears "stored" and before its receiver gets it; this server keeps none.
//!
//! - [`face`]: the open port. TLS, HTTP/1.1, the token before any body, the limits.
//! - [`service`]: what each request does; [`hub`]: who listens.
//! - [`places`]: how many transfers may run.
//! - [`store`], [`record`]: the table and the bucket.
//! - [`room`]: the only memory for texts.
//! - [`aws`]: the small client for these two services, the only ones this process ever calls.
//! - [`settings`], [`health`], [`log`]: where it is told what it is, whether it may run, and what it did.
//!
//! Here is its run loop: [`Messenger::start`] beside the relay's two faces, [`Running::end`] at the relay's end. All of it
//! runs in one task of its own. When that ends, by a fault or a panic, every part of it ends with it: the port is closed,
//! relay.log says why once, and it stays off until the relay starts again.
pub mod aws;
pub mod face;
pub mod health;
pub mod hub;
pub mod log;
pub mod places;
pub mod record;
pub mod room;
pub mod service;
pub mod settings;
pub mod store;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use ai_env_messenger::wire::Code;
use tokio::task::JoinSet;
use tokio::time::{interval, Instant, Interval, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use self::aws::{Aws, Fault};
use self::face::{Face, FaceLimits, House, Port};
use self::health::{Health, Start};
use self::log::Log;
use self::room::Room;
use self::service::{Numbers, Service, Switch};
use self::settings::{Settings, Wanted};
use crate::serve::Clock;

/// The memory for requests and their answers.
pub const REQUESTS_ROOM: usize = 3 * 1_048_576;
/// The memory for the listeners' lines.
pub const LINES_ROOM: usize = 2 * 1_048_576;
/// The messenger's share of the process's memory, which `config.rs` counts beside the relay's own: [`MEMORY_MAX`], the
/// transfers ([`service::transfer::MEMORY_MAX`]) and the kernel's buffers for the port ([`face::SOCKETS_MAX`]) are less.
pub const SHARE: usize = 33_554_432;
/// What the messenger holds at most for its texts and its calls: the rooms, what the face, the service and the log hold
/// beside them, and the connections to AWS, each with an answer. The test `messenger_memory` measures it.
pub const MEMORY_MAX: usize =
    REQUESTS_ROOM + LINES_ROOM + face::CALLS_ROOM + face::MEMORY_MAX + service::MEMORY_MAX + log::MEMORY_MAX + aws::CONNS_MAX * (aws::CONN_MEMORY + aws::dynamo::ANSWER_MAX);
/// The file with the keys for AWS is read this often.
const KEYS: Duration = Duration::from_secs(5);
/// The owner's entries are read this often.
const OWNER: Duration = Duration::from_secs(10);
/// Whether the port may be open is asked this often.
const LOOK: Duration = Duration::from_secs(1);
/// After an attempt to open the port that failed.
const REST: Duration = Duration::from_secs(10);
/// The counts of refusals are written this often.
const MINUTE: Duration = Duration::from_secs(60);
/// What waited too long is looked for this often, the first time within a minute: if that is what ends the process, both
/// ends lie within [`health::WINDOW_S`].
const SWEEP: Duration = Duration::from_secs(3_600);
/// When the port is closed, its connections have this long for their last lines.
const PORT_END: Duration = Duration::from_secs(2);
/// The whole end, a little shorter than the relay's own (R-71).
const END: Duration = Duration::from_millis(4_500);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The relay's messenger: started once, and asked how it is.
pub struct Messenger {
    wanted: Wanted,
    /// Why its port is closed; None while it is open.
    closed: Mutex<Option<String>>,
    parts: OnceLock<Parts>,
    /// Other roots and another port for AWS, for the tests.
    trusting: OnceLock<(rustls::RootCertStore, u16)>,
}

/// What the status asks.
struct Parts {
    service: Service,
    aws: Aws,
    log: Log,
}

/// What the relay's status line says of the messenger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// `none` without its settings, `on` while its port is open, else `off`.
    pub word: &'static str,
    /// Why it is off; empty otherwise. It names a setting, never a value.
    pub why: String,
    /// The service's numbers.
    pub numbers: Numbers,
    /// Lines that its log lost.
    pub log_dropped: u64,
    /// Until when its keys for AWS are good, unix seconds; 0 without any.
    pub keys_until: u64,
}

/// A started messenger. Dropped without [`Running::end`] it ends at once, and the next start counts that as a crash.
pub struct Running {
    stop: CancellationToken,
    task: JoinSet<()>,
}

impl Running {
    /// The orderly end, within 4.5 s: a last line for each listener, the port closed, what is in memory written.
    pub async fn end(mut self) {
        self.stop.cancel();
        while self.task.join_next().await.is_some() {}
    }
}

impl Messenger {
    /// Nothing of it runs yet.
    pub fn new(wanted: Wanted) -> Messenger {
        let closed = match &wanted {
            Wanted::No => String::new(),
            Wanted::Yes(_) => "it has not started".into(),
            Wanted::Broken(why) => why.clone(),
        };
        Messenger { wanted, closed: Mutex::new(Some(closed)), parts: OnceLock::new(), trusting: OnceLock::new() }
    }

    /// For the tests, before the start: AWS is somebody else, on another port. No setting does this.
    #[doc(hidden)]
    pub fn trusts(&self, roots: rustls::RootCertStore, port: u16) {
        let _ = self.trusting.set((roots, port));
    }

    /// Starts it, if the settings want it and are good. It ends with `stop`. The relay never waits for it and hears of no
    /// fault: those are in the status and in relay.log.
    pub fn start(self: &Arc<Self>, house: Arc<dyn House>, clock: Arc<dyn Clock>, stop: CancellationToken) -> Running {
        let mut task = JoinSet::new();
        match &self.wanted {
            Wanted::No => {}
            Wanted::Broken(why) => tracing::error!("messenger: off: {why}"),
            Wanted::Yes(settings) => {
                let (messenger, settings, stop) = (Arc::clone(self), settings.clone(), stop.clone());
                task.spawn(async move { messenger.watch(settings, house, clock, stop).await });
            }
        }
        Running { stop, task }
    }

    /// How it is now.
    pub fn status(&self) -> Status {
        let closed = lock(&self.closed).clone();
        let word = match (&self.wanted, &closed) {
            (Wanted::No, _) => "none",
            (_, None) => "on",
            (_, Some(_)) => "off",
        };
        let mut status = Status { word, why: closed.unwrap_or_default(), ..Status::default() };
        if let Some(parts) = self.parts.get() {
            status.numbers = parts.service.numbers();
            status.log_dropped = parts.log.dropped();
            status.keys_until = parts.aws.keys_until().unwrap_or(0);
        }
        status
    }

    /// The port is open, or closed because of `why`. Each change is one line in relay.log.
    fn say(&self, why: Option<&str>) {
        let mut closed = lock(&self.closed);
        if closed.as_deref() == why {
            return;
        }
        match why {
            Some(why) => tracing::warn!("messenger: its port is closed: {why}"),
            None => tracing::info!("messenger: its port is open"),
        }
        *closed = why.map(str::to_string);
    }

    /// Runs the messenger's one task to its end, whatever that is, and leaves nothing of it behind.
    async fn watch(self: Arc<Self>, settings: Settings, house: Arc<dyn House>, clock: Arc<dyn Clock>, stop: CancellationToken) {
        let health = Health::new(&settings.state_dir);
        let mut work = JoinSet::new();
        work.spawn(Arc::clone(&self).work(settings, health.clone(), house, clock, stop.clone()));
        let late = async {
            stop.cancelled().await;
            tokio::time::sleep(END).await;
        };
        let ended = tokio::select! {
            ended = work.join_next() => ended,
            () = late => None,
        };
        // With it goes all that it had: the port, the connections, the loops.
        drop(work);
        let fault = match ended {
            Some(Ok(Err(why))) => Some(why),
            // The panic itself is in relay.log.
            Some(Err(_)) => Some("a fault in its program".into()),
            Some(Ok(Ok(()))) | None => None,
        };
        if let Some(why) = &fault {
            tracing::error!("messenger: off until the relay starts again: {why}");
        }
        self.say(Some(&fault.unwrap_or_else(|| "the relay stops".into())));
        // Also after a fault: the process goes on, so this was no crash.
        health.ended();
    }

    /// All of the messenger, until `stop`. An error is what it cannot go on with.
    async fn work(self: Arc<Self>, settings: Settings, health: Health, house: Arc<dyn House>, clock: Arc<dyn Clock>, stop: CancellationToken) -> Result<(), String> {
        // Before anything else: what is stored may be what ended the process.
        if let Start::Held(_) = health.start(record::unix(house.now())) {
            tracing::error!("messenger: held back after two unplanned ends");
        }
        let callers = settings.callers;
        let log = Log::open(&settings.log).map_err(|e| format!("its log cannot be opened: {e}"))?;
        let place = aws::Place { region: settings.region, table: settings.table, bucket: settings.bucket, file: settings.aws_file };
        let aws = match self.trusting.get() {
            Some((roots, port)) => Aws::trusting(place, clock, roots.clone(), *port)?,
            None => Aws::new(place, clock)?,
        };
        let room = Room::new(REQUESTS_ROOM);
        let service = Service::new(Arc::clone(&house), aws.clone(), log.clone(), room, Room::new(LINES_ROOM));
        let _ = self.parts.set(Parts { service: service.clone(), aws: aws.clone(), log });
        let face = Face::new(Arc::clone(&house), Arc::new(service.clone()), callers, FaceLimits::default());
        let run = Run { messenger: &self, addr: settings.addr, health, house, aws, service, face, no_keys: Mutex::default() };
        run.read_keys();
        let loops = async { tokio::join!(run.keys(), run.owner(), run.flushes(), run.sweeps()) };
        tokio::select! {
            ended = run.port(&stop) => ended?,
            _ = loops => return Err("one of its loops ended".into()),
            () = run.service.queue_ended() => return Err("the queue of its record ended".into()),
        }
        run.service.end().await;
        Ok(())
    }
}

/// A clock that ticks at once and then every `period`; a late tick moves the next ones.
fn every(period: Duration) -> Interval {
    let mut tick = interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick
}

/// The running messenger's parts, as its loops share them.
struct Run<'a> {
    messenger: &'a Messenger,
    addr: SocketAddr,
    health: Health,
    house: Arc<dyn House>,
    aws: Aws,
    service: Service,
    /// One for every opening, so that what each side has used of its new connections goes on counting.
    face: Arc<Face<Service>>,
    /// Why there are no keys for AWS; None while there are.
    no_keys: Mutex<Option<String>>,
}

impl Run<'_> {
    fn is_open(&self) -> bool {
        lock(&self.messenger.closed).is_none()
    }

    fn read_keys(&self) {
        let fault = self.aws.refresh().err();
        let mut before = lock(&self.no_keys);
        if let Some(why) = fault.as_ref().filter(|why| before.as_ref() != Some(why)) {
            tracing::warn!("messenger: {why}");
        }
        *before = fault;
    }

    async fn keys(&self) {
        let mut tick = every(KEYS);
        loop {
            tick.tick().await;
            self.read_keys();
        }
    }

    /// The owner's entries, whether the port is open or not: he may switch it on.
    async fn owner(&self) {
        let (mut tick, mut before) = (every(OWNER), None::<Fault>);
        loop {
            tick.tick().await;
            let fault = self.service.poll_control().await.err();
            // Missing keys have their own line.
            if let Some(fault) = fault.as_ref().filter(|fault| before.as_ref() != Some(fault) && **fault != Fault::NoKeys) {
                tracing::warn!("messenger: the owner's entries cannot be read: {fault}");
            }
            before = fault;
        }
    }

    async fn flushes(&self) {
        let mut tick = every(MINUTE);
        loop {
            tick.tick().await;
            if self.is_open() {
                self.service.flush().await;
            }
        }
    }

    /// While the port is closed nothing but the owner's entries is read, for the same reason as at the start.
    async fn sweeps(&self) {
        let (mut tick, mut last) = (every(MINUTE), None::<Instant>);
        tick.reset();
        loop {
            tick.tick().await;
            if self.is_open() && last.is_none_or(|last| last.elapsed() >= SWEEP) {
                last = Some(Instant::now());
                if let Err(fault) = self.service.sweep().await {
                    tracing::warn!("messenger: the sweep ended early: {fault}");
                }
            }
        }
    }

    /// Whether everything is there that an open port needs.
    fn ready(&self) -> Result<Switch, String> {
        if self.aws.keys_until().is_none() {
            return Err(lock(&self.no_keys).clone().unwrap_or_else(|| "the keys for AWS have ended".into()));
        }
        let switch = self.service.switch().ok_or("the owner's switch cannot be read")?;
        if !switch.on {
            return Err("switched off".into());
        }
        self.house.keys().ok_or("the key ring or the list of revoked tokens is missing or too old")?;
        self.house.tls().ok_or("the relay's certificate is missing")?;
        Ok(switch)
    }

    /// Opens the port. `running` is written first: without it a crash would not be counted.
    async fn open(&self, switch: Switch) -> Result<Port, String> {
        if !self.health.switched_on(switch.at) {
            return Err("held back since its last start, relay.log says why: switch it on again".into());
        }
        self.health.running().map_err(|e| format!("its state folder cannot be written: {e}"))?;
        Port::open(self.addr).await.map_err(|e| {
            self.health.ended();
            format!("its port cannot be bound: {e}")
        })
    }

    /// The port: open while everything is there, closed within seconds when it is not. Until `stop`.
    async fn port(&self, stop: &CancellationToken) -> Result<(), String> {
        // The first look comes when the owner's entries were read, usually.
        let mut look = every(LOOK);
        look.reset();
        loop {
            let port = loop {
                tokio::select! {
                    _ = look.tick() => {}
                    () = stop.cancelled() => return Ok(()),
                }
                let opened = match self.ready() {
                    Ok(switch) => self.open(switch).await.inspect_err(|_| look.reset_after(REST)),
                    Err(why) => Err(why),
                };
                match opened {
                    Ok(port) => break port,
                    Err(why) => self.messenger.say(Some(&why)),
                }
            };
            self.messenger.say(None);
            let closing = CancellationToken::new();
            let mut serving = Box::pin(Arc::clone(&self.face).serve(port, closing.clone()));
            let why = loop {
                tokio::select! {
                    () = &mut serving => return Err("its port ended".into()),
                    () = stop.cancelled() => break "the relay stops".to_string(),
                    _ = look.tick() => if let Err(why) = self.ready() { break why },
                }
            };
            self.messenger.say(Some(&why));
            // The listeners' last lines first, then no new request.
            self.service.hub().end(|_, _| Some(Code::Off));
            closing.cancel();
            let _ = tokio::time::timeout(PORT_END, serving).await;
            self.health.ended();
        }
    }
}

#[cfg(test)]
mod tests;
