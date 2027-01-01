//! Who listens, and what they are told. For each name one listener at most. In memory are wake-ups and numbers, never a text:
//! a listener reads the next message from the table when its last line has left, so a slow one costs no more than a line.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ai_env_messenger::limits::{BODY_MAX, TICK_S};
use ai_env_messenger::wire::{Code, Event};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::aws::Fault;
use super::face::Lines;
use super::room::Held;
use super::service::{delivery, Caller, Service};
use super::store::Entry;

/// Listeners at the same time.
pub const LISTENERS_MAX: usize = 40;
/// And those of all MicroVMs together, which have places of their own.
pub const LISTENERS_INSIDE: usize = 4;
/// Entries of one look at the table, which are read for their states and dropped.
const PAGE: usize = 10;
/// A message's names and files around its text, in JSON.
pub const AROUND: usize = 8_192;
const TICK: Duration = Duration::from_secs(TICK_S);
/// How long a listener waits after a fault of the table.
const REST: Duration = Duration::from_secs(5);
/// And for a number that is on its way.
const MOMENT: Duration = Duration::from_secs(1);

/// The bytes that a message needs while its answer or its line is made: what the table sent, the text, and the JSON.
pub fn message_place(json: u64) -> usize {
    usize::try_from(json).unwrap_or(BODY_MAX).min(BODY_MAX) * 3 + AROUND
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The listeners by their names.
#[derive(Default)]
pub struct Hub {
    seats: Mutex<HashMap<String, Arc<Seat>>>,
}

/// One listener's place, where it is told what happened.
pub struct Seat {
    /// Its token.
    pub iat: u64,
    /// The token's number.
    pub jti: String,
    /// The token's key.
    pub kid: String,
    said: Mutex<Said>,
    bell: Notify,
    /// Its end interrupts whatever the listener waits for.
    end: CancellationToken,
}

/// What a listener was told and did not hear yet.
#[derive(Default)]
struct Said {
    /// Why it ends.
    end: Option<Code>,
    /// There may be a new message.
    news: bool,
    /// The owner blocked or released a name.
    owner: bool,
    /// A direction rests: sender, receiver, until.
    paused: Vec<(String, String, u64)>,
    /// These were reported: they are with the agent now.
    handed: BTreeSet<u64>,
    /// These expired.
    expired: Vec<u64>,
}

impl Seat {
    fn new(caller: &Caller) -> Arc<Seat> {
        let (jti, kid) = (caller.jti.clone(), caller.kid.clone());
        Arc::new(Seat { iat: caller.iat, jti, kid, said: Mutex::default(), bell: Notify::new(), end: CancellationToken::new() })
    }

    fn tell(&self, what: impl FnOnce(&mut Said)) {
        what(&mut lock(&self.said));
        self.bell.notify_one();
    }

    /// The first reason stays.
    fn finish(&self, code: Code) {
        self.tell(|said| said.end = said.end.or(Some(code)));
        self.end.cancel();
    }

    /// All but the end, which stays said.
    fn hear(&self) -> Said {
        let mut said = lock(&self.said);
        let end = said.end;
        std::mem::replace(&mut *said, Said { end, ..Said::default() })
    }
}

impl Hub {
    /// Gives `caller` the place of its name; who had it is told. A listener with a newer token keeps it, and there are only so
    /// many places.
    pub fn enter(&self, caller: &Caller) -> Result<Arc<Seat>, Code> {
        let mut seats = lock(&self.seats);
        match seats.get(&caller.name) {
            Some(seat) if seat.iat > caller.iat => return Err(Code::TokenReplaced),
            None if seats.len() >= LISTENERS_MAX + LISTENERS_INSIDE => return Err(Code::Busy),
            _ => {}
        }
        let seat = Seat::new(caller);
        if let Some(before) = seats.insert(caller.name.clone(), Arc::clone(&seat)) {
            before.finish(Code::Elsewhere);
        }
        Ok(seat)
    }

    /// The listener has gone. A later one of its name stays.
    fn leave(&self, name: &str, seat: &Arc<Seat>) {
        let mut seats = lock(&self.seats);
        if seats.get(name).is_some_and(|now| Arc::ptr_eq(now, seat)) {
            seats.remove(name);
        }
    }

    /// How many listen.
    pub fn len(&self) -> usize {
        lock(&self.seats).len()
    }

    /// Whether nobody does.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn tell(&self, name: &str, what: impl FnOnce(&mut Said)) {
        let seat = lock(&self.seats).get(name).cloned();
        if let Some(seat) = seat {
            seat.tell(what);
        }
    }

    /// `name` may have a new message.
    pub fn news(&self, name: &str) {
        self.tell(name, |said| said.news = true);
    }

    /// `name` reported its message `number`. The table has that before this is said.
    pub fn handed(&self, name: &str, number: u64) {
        self.tell(name, |said| _ = said.handed.insert(number));
    }

    /// These messages of `name` expired.
    pub fn expired(&self, name: &str, numbers: &[u64]) {
        self.tell(name, |said| said.expired.extend(numbers));
    }

    /// The direction rests: both sides hear it.
    pub fn paused(&self, from: &str, to: &str, until: u64) {
        for side in [from, to] {
            self.tell(side, |said| {
                said.paused.retain(|(f, t, _)| (f.as_str(), t.as_str()) != (from, to));
                said.paused.push((from.into(), to.into(), until));
            });
        }
    }

    /// The owner blocked or released somebody.
    pub fn owner_changed(&self) {
        for seat in lock(&self.seats).values() {
            seat.tell(|said| said.owner = true);
        }
    }

    /// Ends the listeners for which `why` has a reason.
    pub fn end(&self, why: impl Fn(&str, &Seat) -> Option<Code>) {
        for (name, seat) in lock(&self.seats).iter() {
            if let Some(code) = why(name, seat) {
                seat.finish(code);
            }
        }
    }
}

/// A listening connection's lines.
pub struct Listener {
    service: Service,
    name: String,
    to: Vec<String>,
    exp: u64,
    seat: Arc<Seat>,
    greeted: bool,
    ended: bool,
    tick_at: Instant,
    /// The first way through the table: what was handed over before and is not at its end. Then the others.
    again: bool,
    /// How far this way came.
    after: u64,
    /// There may be something behind `after`.
    hungry: bool,
    /// The table had a fault, or a number is on its way: not before this.
    rest: Option<Instant>,
    /// What the first way left out because its sender was blocked: the second one takes it along after the release.
    held: BTreeSet<u64>,
    /// What went out here and was not reported yet, with its sender: it does not go out twice, and it can be taken back.
    pushed: BTreeMap<u64, String>,
    withdrawn: VecDeque<u64>,
    paused: VecDeque<(String, String, u64)>,
}

impl Listener {
    pub(super) fn new(service: Service, caller: &Caller, seat: Arc<Seat>) -> Listener {
        Listener {
            service,
            name: caller.name.clone(),
            to: caller.to.clone(),
            exp: caller.exp,
            seat,
            greeted: false,
            ended: false,
            tick_at: Instant::now() + TICK,
            again: true,
            after: 0,
            hungry: true,
            rest: None,
            held: BTreeSet::new(),
            pushed: BTreeMap::new(),
            withdrawn: VecDeque::new(),
            paused: VecDeque::new(),
        }
    }

    /// Takes in what was said since the last line, and gives the reason if this is the end.
    fn hear(&mut self) -> Option<Code> {
        let said = self.seat.hear();
        for number in said.handed {
            self.pushed.remove(&number);
        }
        for number in said.expired {
            if self.pushed.remove(&number).is_some() {
                self.withdrawn.push_back(number);
            }
        }
        if said.owner {
            let held: Vec<u64> = self.pushed.iter().filter(|(_, from)| self.service.blocks(from)).map(|(n, _)| *n).collect();
            for number in held {
                self.pushed.remove(&number);
                self.withdrawn.push_back(number);
            }
            // What was held back may go now: once more from the first one. What is with the agent is known by `pushed` or, once
            // it was reported, by the table.
            if !self.again {
                self.after = 0;
            }
            self.hungry = true;
        }
        self.hungry |= said.news;
        self.paused.extend(said.paused);
        said.end.or_else(|| (self.service.now() >= self.exp).then_some(Code::TokenEnded))
    }

    /// The next entry that goes out. `after` moves behind those that do not. A number that is missing and may still come
    /// holds back the ones behind it: what was not handed over before goes out in its order.
    async fn find(&mut self) -> Result<Option<Entry>, Fault> {
        loop {
            let page = self.service.page(&self.name, self.after, PAGE).await?;
            let gap = page.gap.filter(|_| !self.again);
            for entry in page.entries.into_iter().take_while(|entry| gap.is_none_or(|gap| entry.number < gap)) {
                let blocked = self.service.blocks(&entry.from);
                if self.again && entry.handed && blocked {
                    self.held.insert(entry.number);
                }
                let due = entry.handed == self.again || self.held.contains(&entry.number);
                if due && !blocked && !self.pushed.contains_key(&entry.number) {
                    return Ok(Some(entry));
                }
                self.after = entry.number;
            }
            if gap.is_some() {
                self.rest = Some(Instant::now() + MOMENT);
                return Ok(None);
            }
            if page.more {
                continue;
            }
            if !self.again {
                self.hungry = false;
                return Ok(None);
            }
            (self.again, self.after) = (false, 0);
        }
    }

    /// What `call` gives, unless a tick is due or the listener ends before.
    async fn unless_due<T>(end: CancellationToken, tick_at: Instant, call: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = end.cancelled() => None,
            got = call => Some(got),
            () = tokio::time::sleep_until(tick_at) => None,
        }
    }

    /// The next message's line. None as soon as anything else may be due.
    async fn message(&mut self) -> Option<Held> {
        let (end, tick_at) = (self.seat.end.clone(), self.tick_at);
        let rest = self.rest.filter(|until| *until > Instant::now());
        if !self.hungry || rest.is_some() {
            let due = rest.filter(|_| self.hungry).map_or(tick_at, |until| until.min(tick_at));
            tokio::select! {
                () = self.seat.bell.notified() => {}
                () = tokio::time::sleep_until(due) => {}
            }
            return None;
        }
        let entry = match Self::unless_due(end.clone(), tick_at, self.find()).await? {
            Ok(entry) => entry?,
            Err(_) => return self.later(),
        };
        // First the place, then the text.
        let room = self.service.lines(entry.json).clone();
        let place = async {
            match room.take(message_place(entry.json), TICK).await {
                Some(place) => place,
                None => std::future::pending().await,
            }
        };
        let place = Self::unless_due(end.clone(), tick_at, place).await?;
        let store = self.service.store().clone();
        let body = match Self::unless_due(end, tick_at, store.body(&entry.id, self.service.now())).await? {
            Ok(Some(body)) => body,
            // Its 30 days are over, or nobody can read it: the next ones must not wait for it.
            Ok(None) | Err(Fault::Malformed) => return self.pass(&entry),
            Err(_) => return self.later(),
        };
        let event = Event::Message(delivery(&entry, body));
        let made = self.service.cpu().weigh(entry.json, move || (line(&event), place)).await;
        let Some((bytes, mut place)) = made else { return self.pass(&entry) };
        // It may have been taken back in the meantime.
        if self.seat.end.is_cancelled() || self.service.blocks(&entry.from) {
            return None;
        }
        self.after = entry.number;
        self.held.remove(&entry.number);
        if !entry.handed {
            self.pushed.insert(entry.number, entry.from);
        }
        place.shrink(bytes.len());
        Some(Held { bytes: bytes.into(), place: Some(place) })
    }

    fn later(&mut self) -> Option<Held> {
        self.rest = Some(Instant::now() + REST);
        None
    }

    /// Goes past a message without a body that can be read.
    fn pass(&mut self, entry: &Entry) -> Option<Held> {
        tracing::error!("messenger: a waiting message has no body that can be read");
        self.after = entry.number;
        None
    }
}

/// An event as one line. JSON writes every line end of a text as an escape.
fn line(event: &Event) -> Vec<u8> {
    let mut line = serde_json::to_vec(event).unwrap_or_default();
    line.push(b'\n');
    line
}

impl Lines for Listener {
    async fn next(&mut self) -> Option<Held> {
        if self.ended {
            return None;
        }
        loop {
            if let Some(code) = self.hear() {
                self.ended = true;
                return Some(line(&Event::Bye { code }).into());
            }
            if !self.greeted {
                self.greeted = true;
                let hello = Event::Hello { name: self.name.clone(), to: self.to.clone(), now: self.service.now(), exp: self.exp };
                return Some(line(&hello).into());
            }
            if let Some(number) = self.withdrawn.pop_front() {
                return Some(line(&Event::Withdrawn { number }).into());
            }
            if let Some((from, to, until)) = self.paused.pop_front() {
                return Some(line(&Event::Paused { from, to, until }).into());
            }
            if Instant::now() >= self.tick_at {
                self.tick_at = Instant::now() + TICK;
                return Some(line(&Event::Tick).into());
            }
            if let Some(message) = self.message().await {
                return Some(message);
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.service.hub().leave(&self.name, &self.seat);
    }
}
