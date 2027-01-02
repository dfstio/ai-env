//! What the table holds, and how it changes (`contract.md`, section 4). Every change that depends on what was there says so
//! in its conditions, so two of them never count as one and a repeat never counts twice. The times are the caller's.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use ai_env_messenger::limits::{CLOCK_SKEW_S, FILE_BYTES_PER_DAY, KEEP_S, PAUSE_S, UPLOAD_S, WAITING_MAX, WAIT_S};
use ai_env_messenger::wire::{FileToUpload, Kind, State};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::aws::dynamo::{Item, Key, NotWritten, Query, Table, Value, When, Write};
use super::aws::{Fault, CONNS_MAX};

const HOUR_S: u64 = 3_600;
const DAY_S: u64 = 86_400;
/// A name's numbers outlive its last message by a week, so they never begin again beside an entry that DynamoDB deletes late.
const NAME_KEEP_S: u64 = KEEP_S + 7 * DAY_S;
/// How long a client id is known.
const SEND_KEEP_S: u64 = 8 * DAY_S;
/// How long an upload may wait for its message.
const UPLOAD_KEEP_S: u64 = DAY_S;
/// A change that lost against another one is read again and repeated at most this often.
const REPEATS: u32 = 5;
/// And only once after this time: a table that does not answer takes long for each call, and somebody waits. Once always,
/// because the next look tells whether a write without an answer happened.
const REPEATS_FOR: Duration = Duration::from_secs(20);
/// Entries of one query. A dozen of them cost no more than one.
const PAGE: usize = 100;
/// Messages get their numbers in the order of their times, but for the minutes that a send can take.
const LATE_S: u64 = HOUR_S;
/// A number that is missing before a younger entry than this may still come: AWS lets a read see a transaction in halves,
/// a name's next number before the entry. Longer than a send can take at the table. Else it is one of 30 days ago.
const GAP_S: u64 = 300;

/// The table's items as the messenger knows them.
#[derive(Clone)]
pub struct Store {
    table: Table,
}

/// The owner's entries: all of the partition `CONTROL`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Control {
    /// The switch; off when it was never set.
    pub on: bool,
    /// When it was set.
    pub at: u64,
    /// The names that were revoked at some time.
    pub blocked: BTreeMap<String, Block>,
    /// When the owner lifted the pause of a direction, sender and receiver.
    pub lifted: BTreeMap<(String, String), u64>,
}

/// A revoked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    /// Since when.
    pub at: u64,
    /// When it was released; 0 while it is blocked.
    pub released: u64,
}

impl Control {
    /// Whether the name is blocked now.
    pub fn blocks(&self, name: &str) -> bool {
        self.blocked.get(name).is_some_and(|b| b.released == 0)
    }

    /// Whether a token of this name, signed at `iat`, is refused: the name is blocked, or it was when or after this token
    /// was signed.
    pub fn refuses(&self, name: &str, iat: u64) -> bool {
        self.blocked.get(name).is_some_and(|b| b.released == 0 || iat <= b.at)
    }

    /// The entries' meaning. What cannot be read opens nothing: such a switch is off, such a name is blocked, such a pause
    /// is not lifted. An entry of a kind that is not known here says nothing.
    fn of(items: &[Item]) -> Control {
        let mut control = Control::default();
        for item in items {
            let Some(sk) = text(item, "sk") else { continue };
            if sk == "SWITCH" {
                let at = number(item, "at");
                control.on = yes(item, "on") == Some(true) && at.is_some();
                control.at = at.unwrap_or(0);
            } else if let Some(name) = sk.strip_prefix("NAME#") {
                let block = number(item, "at").map(|at| Block { at, released: number(item, "released").unwrap_or(0) });
                control.blocked.insert(name.into(), block.unwrap_or(Block { at: 0, released: 0 }));
            } else if let Some((from, to)) = sk.strip_prefix("PAUSE#").and_then(|pair| pair.split_once('#')) {
                if let Some(at) = number(item, "lifted") {
                    control.lifted.insert((from.into(), to.into()), at);
                }
            }
        }
        control
    }
}

/// A name that a token was shown for, or that somebody wrote to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// The number of its next message.
    pub next: u64,
    /// Messages below it belong to an earlier holder: this one never sees them.
    pub start: u64,
    /// No message below it waits.
    pub low: u64,
    /// Its newest token; `iat` is 0 while only others wrote to it.
    pub iat: u64,
    /// The same token's number.
    pub jti: String,
    /// The same token's end.
    pub exp: u64,
    /// The id of its last fresh start; empty for none.
    pub fresh: String,
}

/// What a token is to its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Newest {
    /// The newest one, and the table says so.
    Yes(Name),
    /// A newer one was shown, or another one of the same second.
    Replaced,
}

/// Which side of a message an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The receiver's.
    In,
    /// The sender's.
    Out,
}

/// One message in one agent's numbering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The number.
    pub number: u64,
    /// The side.
    pub side: Side,
    /// The message's id, which no agent sees.
    pub id: String,
    /// Its sender.
    pub from: String,
    /// The sender's side: each receiver with its number there. The receiver's side: empty.
    pub to: Vec<(String, u64)>,
    /// What the text is.
    pub kind: Kind,
    /// The text's bytes.
    pub size: u64,
    /// The bytes of the text as JSON writes it: what a reader needs a place for.
    pub json: u64,
    /// How many files it has.
    pub files: u32,
    /// This agent's number of the message that it answers.
    pub re: Option<u64>,
    /// The receiver's side: where it stands.
    pub state: State,
    /// Since when.
    pub since: u64,
    /// When it was stored.
    pub at: u64,
    /// It was handed over at least once.
    pub handed: bool,
}

/// What a name has not at its end: [`Store::waiting`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Page {
    /// The oldest first.
    pub entries: Vec<Entry>,
    /// There are more behind the last.
    pub more: bool,
    /// This number is missing and may still come. Whoever goes past it now must come back.
    pub gap: Option<u64>,
}

/// A file in a message's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The name it is shown with.
    pub name: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256 in hex.
    pub sha256: String,
    /// Its place in the bucket.
    pub key: String,
    /// Its version there.
    pub version: String,
}

/// A message's text and files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    /// Its sender.
    pub from: String,
    /// Its receivers.
    pub to: Vec<String>,
    /// What the text is.
    pub kind: Kind,
    /// The text.
    pub text: String,
    /// The files.
    pub files: Vec<Kept>,
    /// When it was stored.
    pub at: u64,
}

/// A message on its way into the table. S3 has it already.
#[derive(Debug, Clone)]
pub struct Sending {
    /// Its id.
    pub id: String,
    /// The id that the sender's program chose.
    pub client_id: String,
    /// The hash of what the sender's program asked for.
    pub hash: String,
    /// The text and the files, with the time that counts for all.
    pub body: Body,
    /// The sender's number of the message that it answers.
    pub re: Option<u64>,
    /// The token's limit for each direction.
    pub per_hour: u32,
}

/// A message that is in the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// Its id.
    pub id: String,
    /// The sender's number.
    pub number: u64,
    /// When.
    pub at: u64,
    /// Each receiver with its number there, in the order of the request.
    pub to: Vec<(String, u64)>,
}

/// What a client id led to before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Before {
    /// Nothing.
    Nothing,
    /// The same request: this is its message.
    Same(Placed),
    /// Another request.
    Other,
}

/// Why a message is not in the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotSent {
    /// The client id came before, with this result.
    Before(Before),
    /// The direction to this receiver rests.
    Paused {
        /// The receiver.
        name: String,
        /// Until then.
        until: u64,
        /// It began with this message: both sides are told, once.
        began: bool,
    },
    /// Too many messages of this sender wait there.
    InboxFull {
        /// The receiver.
        name: String,
    },
    /// The number that it answers is no message between these two.
    NoSuchMessage,
    /// Others changed the same items each time.
    Busy,
    /// The table.
    Fault(Fault),
}

/// Why a state did not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotReported {
    /// This agent received no message of this number.
    NoSuchMessage,
    /// The state cannot follow this one.
    BadState(State),
    /// Others changed the same items each time.
    Busy,
    /// The table.
    Fault(Fault),
}

impl Store {
    /// The messenger's view of `table`.
    pub fn new(table: Table) -> Store {
        Store { table }
    }

    /// All of the owner's entries. One that cannot be read counts as closed: [`Control::of`].
    pub async fn control(&self) -> Result<Control, Fault> {
        let mut items = Vec::new();
        let mut from = " ".to_string();
        loop {
            let page = self.table.query(&Query { pk: "CONTROL".into(), from, to: "~".into(), backwards: false, limit: PAGE as u32 }).await?;
            let last = page.items.last().and_then(|i| text(i, "sk")).map(|last| format!("{last} "));
            items.extend(page.items);
            if !page.more {
                return Ok(Control::of(&items));
            }
            // The rest can hold a blocked name: without a way to it there is no answer.
            from = last.ok_or(Fault::Malformed)?;
        }
    }

    /// A name's item.
    pub async fn name(&self, name: &str) -> Result<Option<Name>, Fault> {
        self.table.get(&name_key(name)).await?.as_ref().map(name_of).transpose()
    }

    /// Makes the token of (`iat`, `jti`) the newest of its name, unless a newer one was shown. Before the answer the table
    /// has it.
    pub async fn newest(&self, name: &str, iat: u64, jti: &str, exp: u64, now: u64) -> Result<Newest, Fault> {
        let mut rounds = Rounds::begin();
        loop {
            let me = self.known(name, self.table.get(&name_key(name)).await?).await?;
            if me.name.iat == iat && me.name.jti == jti {
                return Ok(Newest::Yes(me.name));
            }
            if me.name.iat >= iat {
                return Ok(Newest::Replaced);
            }
            let (old, new) = (me.name.iat, Name { iat, jti: jti.into(), exp, ..me.name.clone() });
            let set = vec![("iat", Value::N(iat)), ("jti", s(jti)), ("exp", Value::N(exp))];
            match self.table.write(me.change(name, new.clone(), set, vec![When::Is("iat", Value::N(old))], now)).await {
                Ok(()) => return Ok(Newest::Yes(new)),
                Err(why) => rounds.again(why).await?,
            }
        }
    }

    /// The name begins anew: what it has up to now belongs to an earlier holder. [`Store::expire`] then ends what waited. `id`
    /// names this one beginning: the same id again changes nothing, whatever came since.
    pub async fn begin_anew(&self, name: &str, id: &str, now: u64) -> Result<Name, Fault> {
        let mut rounds = Rounds::begin();
        // The number that the first look found: what comes while this is repeated is the new holder's already.
        let mut begin = None;
        loop {
            let me = self.known(name, self.table.get(&name_key(name)).await?).await?;
            if me.name.fresh == id {
                return Ok(me.name);
            }
            let old = me.name.start;
            let start = (*begin.get_or_insert(me.name.next)).max(old);
            let new = Name { start, fresh: id.into(), ..me.name.clone() };
            let set = vec![("start", Value::N(start)), ("fresh", s(id))];
            match self.table.write(me.change(name, new.clone(), set, vec![When::Is("start", Value::N(old))], now)).await {
                Ok(()) => return Ok(new),
                Err(why) => rounds.again(why).await?,
            }
        }
    }

    /// What `client_id` of `from` led to. `hash` tells the same request from another.
    pub async fn before(&self, from: &str, client_id: &str, hash: &str) -> Result<Before, Fault> {
        before_of(self.table.get(&send_key(from, client_id)).await?.as_ref(), hash)
    }

    /// Whether message `id` from `from` may go to each of `to`: one read for each, before its files are taken and anything is
    /// written for it. If it is one too many in this hour, the pause of that direction begins here.
    pub async fn may_send(&self, id: &str, from: &str, to: &[String], per_hour: u32, lifted: &BTreeMap<(String, String), u64>, now: u64) -> Result<(), NotSent> {
        let mut rounds = Rounds::begin();
        let mut maybe_paused = false;
        'round: loop {
            let pairs = self.items(to.iter().map(|name| pair_key(from, name)).collect()).await?;
            for (name, item) in to.iter().zip(&pairs) {
                let pair = Pair::of(item.as_ref(), now)?;
                let was_lifted = lifted.get(&(from.to_string(), name.clone())).copied();
                match pair.one_more(now, per_hour, was_lifted) {
                    Turn::Goes(_) => {}
                    Turn::Full => return Err(NotSent::InboxFull { name: name.clone() }),
                    Turn::Rests(until) => {
                        // This call's own pause, if the answer to its write was lost.
                        let began = maybe_paused && pair.by == id;
                        return Err(NotSent::Paused { name: name.clone(), until, began });
                    }
                    Turn::Begins(rests) => {
                        let until = rests.paused + PAUSE_S;
                        match self.table.write(pair.change(from, name, Pair { by: id.into(), ..rests })).await {
                            Ok(()) => return Err(NotSent::Paused { name: name.clone(), until, began: true }),
                            Err(why) => {
                                maybe_paused |= unsure(&why);
                                rounds.again(why).await?;
                                continue 'round;
                            }
                        }
                    }
                }
            }
            return Ok(());
        }
    }

    /// The body, then in one transaction its numbers and entries, all or none. `lifted` holds the owner's lifted pauses. When
    /// a direction rests or is full since [`Store::may_send`], that says so.
    ///
    /// Everything is decided on what was read, and the transaction's conditions say that it is still so. When an answer of
    /// the table was lost, the message may be there: it is looked for before anything is said, and written again only if it
    /// is not. Two of the same message never both get in, because both make the item with the client id.
    pub async fn send(&self, new: &Sending, lifted: &BTreeMap<(String, String), u64>) -> Result<Placed, NotSent> {
        let mut rounds = Rounds::begin();
        let (mut has_body, mut maybe_sent) = (false, false);
        'round: loop {
            let seen = match self.seen(new).await {
                Err(fault) if maybe_sent => {
                    rounds.again(NotWritten::Fault(fault)).await?;
                    continue 'round;
                }
                seen => seen?,
            };
            match seen.before {
                Before::Nothing => {}
                Before::Same(placed) if maybe_sent => return Ok(placed),
                before => return Err(NotSent::Before(before)),
            }
            let reference = match new.re {
                None => None,
                Some(_) => Some(reference(&seen, new).ok_or(NotSent::NoSuchMessage)?),
            };
            let mut pairs = Vec::new();
            for to in &seen.to {
                let was_lifted = lifted.get(&(new.body.from.clone(), to.name.clone())).copied();
                let Turn::Goes(pair) = to.pair.one_more(new.body.at, new.per_hour, was_lifted) else {
                    self.may_send(&new.id, &new.body.from, &new.body.to, new.per_hour, lifted, new.body.at).await?;
                    // Others changed it in between.
                    rounds.again(NotWritten::Conflict).await?;
                    continue 'round;
                };
                pairs.push(pair);
            }
            if !has_body {
                self.table.write(body_write(new)).await.map_err(|why| match why {
                    NotWritten::Fault(fault) => NotSent::Fault(fault),
                    _ => NotSent::Busy,
                })?;
                has_body = true;
            }
            let (placed, writes) = placing(new, &seen, pairs, reference);
            let Err(why) = self.table.write_all(writes).await else { return Ok(placed) };
            maybe_sent |= unsure(&why);
            if let Err(stop) = rounds.again(why).await {
                if maybe_sent {
                    if let Before::Same(placed) = self.before(&new.body.from, &new.client_id, &new.hash).await? {
                        return Ok(placed);
                    }
                }
                return Err(stop.into());
            }
        }
    }

    /// One entry of `name` as it stands at `now`: none below its start or older than 30 days, and `expired` once it waited
    /// for 7 days, also before [`Store::expire`] wrote that down.
    pub async fn entry(&self, name: &str, number: u64, now: u64) -> Result<Option<Entry>, Fault> {
        // Both at once, whatever the number: how long the answer takes says nothing.
        let [me, item] = self.get([name_key(name), box_key(name, number)]).await?;
        let (Some(me), Some(item)) = (me, item) else { return Ok(None) };
        let (me, entry) = (name_of(&me)?, entry_of(&item).ok_or(Fault::Malformed)?);
        Ok(entry.lives(me.start, now).then(|| entry.at_time(now)))
    }

    /// What `name` received above `after` and is not at its end, at most `limit`.
    pub async fn waiting(&self, name: &str, after: u64, limit: usize, now: u64) -> Result<Page, Fault> {
        let mut found = Page::default();
        let Some(me) = self.name(name).await? else { return Ok(found) };
        let mut from = me.low.max(me.start).max(after.saturating_add(1));
        while from < me.next {
            let (entries, more) = self.entries(name, from, me.next - 1, limit.saturating_add(1).clamp(12, PAGE)).await?;
            for (number, entry) in entries {
                if number > from && entry.as_ref().is_some_and(|e| now < e.at + GAP_S) {
                    found.gap.get_or_insert(from);
                }
                from = number + 1;
                let Some(entry) = entry.filter(|e| e.lives(me.start, now)).map(|e| e.at_time(now)).filter(Entry::waits) else { continue };
                if found.entries.len() == limit {
                    found.more = true;
                    return Ok(found);
                }
                found.entries.push(entry);
            }
            if !more {
                break;
            }
        }
        Ok(found)
    }

    /// A message's text and files.
    pub async fn body(&self, id: &str, now: u64) -> Result<Option<Body>, Fault> {
        let Some(item) = self.table.get(&body_key(id)).await? else { return Ok(None) };
        let body = body_of(&item).ok_or(Fault::Malformed)?;
        Ok((body.at + KEEP_S > now).then_some(body))
    }

    /// The receivers of the sender's own entry: name, state, since when. A receiver that began anew ended what waited, also
    /// before [`Store::expire`] wrote that down. A receiver's entry that is not there or cannot be read is `unknown`.
    pub async fn receivers(&self, sent: &Entry, now: u64) -> Result<Vec<(String, State, u64)>, Fault> {
        let items = self.items(sent.to.iter().map(|(name, number)| box_key(name, *number)).collect()).await?;
        let mut receivers: Vec<(String, State, u64)> = Vec::new();
        for ((name, _), item) in sent.to.iter().zip(&items) {
            let entry = item.as_ref().and_then(entry_of).filter(|e| e.id == sent.id).map(|e| e.at_time(now));
            receivers.push(entry.map_or((name.clone(), State::Unknown, sent.at), |e| (name.clone(), e.state, e.since)));
        }
        // Only a message that waits still can lie below a start that nobody applied to it yet.
        let open: Vec<usize> = (0..receivers.len()).filter(|&i| open(receivers[i].1)).collect();
        let names = self.items(open.iter().map(|&i| name_key(&receivers[i].0)).collect()).await?;
        for (i, item) in open.into_iter().zip(names) {
            let start = item.as_ref().map(name_of).transpose()?.map_or(0, |n| n.start);
            if sent.to[i].1 < start {
                receivers[i] = (receivers[i].0.clone(), State::Expired, now);
            }
        }
        Ok(receivers)
    }

    /// The receiver reports a state. The answer is the entry as it is now, and whether that changed it: the same report
    /// again changes nothing, not even `since`.
    pub async fn report(&self, name: &str, number: u64, state: State, now: u64) -> Result<(Entry, bool), NotReported> {
        let mut rounds = Rounds::begin();
        let mut maybe_done = false;
        loop {
            let entry = match self.entry(name, number, now).await {
                Err(fault) if maybe_done => {
                    rounds.again(NotWritten::Fault(fault)).await?;
                    continue;
                }
                entry => entry?.filter(|e| e.side == Side::In).ok_or(NotReported::NoSuchMessage)?,
            };
            if !entry.state.may_become(state) {
                return Err(NotReported::BadState(entry.state));
            }
            if entry.state == state {
                // Since this moment: this call's own change, if the answer to its write was lost.
                let changed = maybe_done && entry.since == now;
                return Ok((entry, changed));
            }
            let next = Entry { state, since: now, handed: true, ..entry.clone() };
            match self.change(name, &entry, &next).await {
                Ok(()) => return Ok((next, true)),
                Err(why) => {
                    maybe_done |= unsure(&why);
                    rounds.again(why).await?;
                }
            }
        }
    }

    /// Ends what `name` did not take in 7 days or before it began anew, at most `limit` entries, and moves `low` up. It
    /// answers with the entries that it ended; fewer than `limit` means that there are no more. After a fault it answers with
    /// what it had ended by then, and the next sweep goes on.
    pub async fn expire(&self, name: &str, limit: usize, now: u64) -> Result<Vec<Entry>, Fault> {
        let mut ended = Vec::new();
        match self.sweep(name, limit, now, &mut ended).await {
            Err(fault) if ended.is_empty() => Err(fault),
            _ => Ok(ended),
        }
    }

    async fn sweep(&self, name: &str, limit: usize, now: u64, ended: &mut Vec<Entry>) -> Result<(), Fault> {
        let Some(me) = self.name(name).await? else { return Ok(()) };
        // The first entry that this sweep leaves waiting. An entry that cannot be read may be one, too, and so may a number
        // that is missing and may still come. `from` never goes past what the table showed: `next` can be there before the
        // entry.
        let mut low = None;
        let mut from = me.low;
        'all: while from < me.next {
            let (entries, more) = self.entries(name, from, me.next - 1, PAGE).await?;
            for (number, entry) in entries {
                if ended.len() == limit {
                    break 'all;
                }
                if number > from && entry.as_ref().is_none_or(|e| now < e.at + GAP_S) {
                    low.get_or_insert(from);
                }
                from = number + 1;
                match entry {
                    Some(e) if e.side == Side::Out || e.state.is_final() => {}
                    Some(e) if e.waits() && (number < me.start || e.at + WAIT_S <= now) => self.end(name, e, now, ended).await?,
                    Some(e) => {
                        low.get_or_insert(number);
                        if number >= me.start && e.at + WAIT_S > now + LATE_S {
                            break 'all;
                        }
                    }
                    None => _ = low.get_or_insert(number),
                }
            }
            if !more {
                break;
            }
        }
        let low = low.unwrap_or(from);
        if low > me.low {
            // Nothing below it waits, and nothing below it comes any more: it stays true whatever happens meanwhile. If it
            // is not written, the next reader only looks at more entries.
            let set = vec![("low", Value::N(low)), ("ttl", Value::N(now + NAME_KEEP_S))];
            let _ = self.table.write(Write::Update { key: name_key(name), set, remove: Vec::new(), when: vec![When::Is("low", Value::N(me.low))] }).await;
        }
        Ok(())
    }

    /// Ends one entry that waited too long, and adds it to `ended` unless somebody else ended it meanwhile. When the table
    /// may have done it and then does not answer any more, it is added before the fault: nobody would find out later. If it
    /// was not done, the next sweep ends it once more, and the record takes the same step twice without harm.
    async fn end(&self, name: &str, mut entry: Entry, now: u64, ended: &mut Vec<Entry>) -> Result<(), Fault> {
        let since = now.min(entry.at + WAIT_S);
        let mut rounds = Rounds::begin();
        let mut maybe_done = false;
        while entry.waits() {
            let next = Entry { state: State::Expired, since, ..entry.clone() };
            let Err(why) = self.change(name, &entry, &next).await else {
                ended.push(next);
                return Ok(());
            };
            maybe_done |= unsure(&why);
            let read = match rounds.again(why).await {
                Ok(()) => self.table.get(&box_key(name, entry.number)).await,
                Err(stop) => Err(stop.into()),
            };
            match read {
                Ok(item) => match item.as_ref().and_then(entry_of) {
                    Some(read) => entry = read,
                    None => return Ok(()),
                },
                Err(fault) => {
                    ended.extend(maybe_done.then_some(next));
                    return Err(fault);
                }
            }
        }
        if maybe_done && entry.state == State::Expired && entry.since == since {
            ended.push(entry);
        }
        Ok(())
    }

    /// The receiver's entry goes from `old` to `new`. An end takes it off the sender's count of open messages in the same
    /// transaction; an entry ends once, so it is taken off once.
    async fn change(&self, name: &str, old: &Entry, new: &Entry) -> Result<(), NotWritten> {
        let set = vec![("state", s(state_word(new.state))), ("since", Value::N(new.since)), ("handed", Value::Bool(new.handed))];
        let entry = Write::Update { key: box_key(name, old.number), set, remove: Vec::new(), when: vec![When::Is("state", s(state_word(old.state)))] };
        if !new.state.is_final() {
            return self.table.write(entry).await;
        }
        let key = pair_key(&old.from, name);
        let pair = self.table.get(&key).await.map_err(NotWritten::Fault)?;
        match pair.as_ref().and_then(|p| Some((number(p, "open")?, number(p, "since")?))) {
            // This read can come before the message's own transaction was whole, and then the count does not hold it yet: the
            // condition fails, or there is no count at all, and everything is read again.
            Some((open, since)) if since <= old.at => {
                let less = Write::Update { key, set: vec![("open", Value::N(open.saturating_sub(1)))], remove: Vec::new(), when: vec![When::Is("open", Value::N(open))] };
                self.table.write_all(vec![entry, less]).await
            }
            None if pair.is_none() && new.since < old.at + GAP_S => Err(NotWritten::Conflict),
            _ => self.table.write(entry).await,
        }
    }

    /// Names after `after`, in order, at most `limit`: the sweep's way through all of them. Fewer than `limit`: no more.
    pub async fn names(&self, after: Option<&str>, limit: u32) -> Result<Vec<String>, Fault> {
        let from = after.map_or(" ".to_string(), |a| format!("{a} "));
        let page = self.table.query(&Query { pk: "NAMES".into(), from, to: "~".into(), backwards: false, limit }).await?;
        Ok(page.items.iter().filter_map(|i| text(i, "sk")).map(str::to_string).collect())
    }

    /// Counts files of `bytes` into the day's sum of `name`. False if they do not fit any more; then nothing was counted.
    /// After a fault they may be counted.
    pub async fn day(&self, name: &str, bytes: u64, now: u64) -> Result<bool, Fault> {
        let mut day = crate::reqlog::rfc3339_ms(SystemTime::UNIX_EPOCH + Duration::from_secs(now));
        day.truncate("yyyy-mm-dd".len());
        let key = Key { pk: format!("DAY#{name}"), sk: day };
        let mut rounds = Rounds::begin();
        loop {
            let item = self.table.get(&key).await?;
            let (old, when) = match &item {
                Some(item) => number(item, "bytes").map(|old| (old, When::Is("bytes", Value::N(old)))).ok_or(Fault::Malformed)?,
                None => (0, When::New),
            };
            let Some(sum) = old.checked_add(bytes).filter(|sum| *sum <= FILE_BYTES_PER_DAY) else { return Ok(false) };
            let set = vec![("bytes", Value::N(sum)), ("ttl", Value::N(now + 2 * DAY_S))];
            match self.table.write(Write::Update { key: key.clone(), set, remove: Vec::new(), when: vec![when] }).await {
                Ok(()) => return Ok(true),
                Err(NotWritten::Fault(fault)) => return Err(fault),
                Err(why) => rounds.again(why).await?,
            }
        }
    }

    /// Keeps what was announced of an upload.
    pub async fn announce(&self, name: &str, upload: &str, file: &FileToUpload, now: u64) -> Result<(), Fault> {
        let item = item(
            upload_key(name, upload),
            [("file", s(&file.name)), ("size", Value::N(file.size)), ("sha256", s(&file.sha256)), ("ttl", Value::N(now + UPLOAD_KEEP_S))],
        );
        self.table.write(Write::Put { item, when: Vec::new() }).await.map_err(|why| Stop::from(why).into())
    }

    /// What was announced, for its bytes. None if it never was, or too long ago.
    pub async fn expected(&self, name: &str, upload: &str, now: u64) -> Result<Option<FileToUpload>, Fault> {
        let found = self.upload(name, upload).await?;
        Ok(found.filter(|(_, _, ttl)| now + UPLOAD_KEEP_S < ttl + UPLOAD_S).map(|(_, file, _)| file))
    }

    /// The same for message `id` that names it. None after a day, if its bytes did not come, or if another message took it.
    pub async fn brought(&self, name: &str, upload: &str, id: &str, now: u64) -> Result<Option<FileToUpload>, Fault> {
        let good = |item: &Item| text(item, "found") == Some("") && item.get("id").is_none_or(|taken| *taken == s(id));
        Ok(self.upload(name, upload).await?.filter(|(item, _, ttl)| *ttl > now && good(item)).map(|(_, file, _)| file))
    }

    /// An upload's item, what was announced in it, and its end.
    async fn upload(&self, name: &str, upload: &str) -> Result<Option<(Item, FileToUpload, u64)>, Fault> {
        let Some(item) = self.table.get(&upload_key(name, upload)).await? else { return Ok(None) };
        let read = || Some((FileToUpload { name: text(&item, "file")?.into(), size: number(&item, "size")?, sha256: text(&item, "sha256")?.into() }, number(&item, "ttl")?));
        let (file, ttl) = read().ok_or(Fault::Malformed)?;
        Ok(Some((item, file, ttl)))
    }

    /// The bytes of an upload are in the bucket, and the filter found nothing in them.
    pub async fn arrived(&self, name: &str, upload: &str, file: &FileToUpload) -> Result<(), Fault> {
        let (key, set) = (upload_key(name, upload), vec![("found", s(""))]);
        let when = vec![When::Is("sha256", s(&file.sha256))];
        self.table.write(Write::Update { key, set, remove: Vec::new(), when }).await.map_err(|why| Stop::from(why).into())
    }

    /// Message `id` takes an upload, and no other one ever gets it: each has a copy that stays for 30 days, and the day's sum
    /// counts an upload once. False if another one was faster.
    pub async fn take_upload(&self, name: &str, upload: &str, id: &str) -> Result<bool, Fault> {
        let key = upload_key(name, upload);
        let mut rounds = Rounds::begin();
        loop {
            let Some(item) = self.table.get(&key).await? else { return Ok(false) };
            if let Some(taken) = item.get("id") {
                return Ok(*taken == s(id));
            }
            let when = vec![When::Lacks("id"), When::Is("ttl", Value::N(number(&item, "ttl").ok_or(Fault::Malformed)?))];
            match self.table.write(Write::Update { key: key.clone(), set: vec![("id", s(id))], remove: Vec::new(), when }).await {
                Ok(()) => return Ok(true),
                Err(why) => rounds.again(why).await?,
            }
        }
    }

    /// Adds to the counts of refused requests of `name` (`-` for nobody's) in the hour of `now`. After a fault they may be
    /// added.
    pub async fn refused(&self, name: &str, counts: &BTreeMap<&'static str, u64>, now: u64) -> Result<(), Fault> {
        let key = Key { pk: format!("REFUSED#{name}"), sk: (now / HOUR_S).to_string() };
        let mut rounds = Rounds::begin();
        loop {
            let item = self.table.get(&key).await?.unwrap_or_default();
            let mut set = vec![("ttl", Value::N(now + KEEP_S))];
            let mut when = Vec::new();
            for (code, count) in counts {
                let old = number(&item, code);
                set.push((code, Value::N(old.unwrap_or(0).saturating_add(*count))));
                when.push(old.map_or(When::Lacks(code), |old| When::Is(code, Value::N(old))));
            }
            match self.table.write(Write::Update { key: key.clone(), set, remove: Vec::new(), when }).await {
                Ok(()) => return Ok(()),
                Err(NotWritten::Fault(fault)) => return Err(fault),
                Err(why) => rounds.again(why).await?,
            }
        }
    }

    /// Several items, in the order of their keys, as many at once as there are connections: the shorter this takes, the
    /// less others change before the write. More of them would only wait, each with its request in memory.
    async fn items(&self, keys: Vec<Key>) -> Result<Vec<Option<Item>>, Fault> {
        let mut found = vec![None; keys.len()];
        let mut keys = keys.into_iter().enumerate();
        let mut reads = JoinSet::new();
        loop {
            for (i, key) in keys.by_ref().take(CONNS_MAX - reads.len()) {
                let table = self.table.clone();
                reads.spawn(async move { (i, table.get(&key).await) });
            }
            let Some(read) = reads.join_next().await else { return Ok(found) };
            let (i, item) = read.map_err(|_| Fault::Unavailable)?;
            found[i] = item?;
        }
    }

    async fn get<const N: usize>(&self, keys: [Key; N]) -> Result<[Option<Item>; N], Fault> {
        self.items(keys.into()).await?.try_into().map_err(|_| Fault::Malformed)
    }

    /// Entries of `name` from one number to another, both included, with their numbers, at most `limit`; and whether there
    /// can be more. One that is not of its form is None.
    async fn entries(&self, name: &str, from: u64, to: u64, limit: usize) -> Result<(Vec<(u64, Option<Entry>)>, bool), Fault> {
        let (Key { pk, sk: from }, Key { sk: to, .. }) = (box_key(name, from), box_key(name, to));
        let page = self.table.query(&Query { pk, from, to, backwards: false, limit: limit as u32 }).await?;
        let entries: Vec<_> = page.items.iter().filter_map(|i| Some((number_of(i)?, entry_of(i)))).collect();
        if entries.iter().any(|(_, entry)| entry.is_none()) {
            tracing::warn!("messenger: an entry in the table is not of its form");
        }
        if entries.is_empty() && page.more {
            return Err(Fault::Malformed);
        }
        Ok((entries, page.more))
    }

    /// A name's item, or how a name without one begins: behind every entry that DynamoDB still holds, so that no number
    /// comes twice, and giving none of them out.
    async fn known(&self, name: &str, item: Option<Item>) -> Result<Known, Fault> {
        if let Some(item) = item {
            return Ok(Known { name: name_of(&item)?, new: false });
        }
        let (Key { pk, sk: from }, Key { sk: to, .. }) = (box_key(name, 0), box_key(name, NUMBER_MAX));
        let page = self.table.query(&Query { pk, from, to, backwards: true, limit: 1 }).await?;
        let next = match page.items.first() {
            Some(last) => number_of(last).ok_or(Fault::Malformed)? + 1,
            None => 1,
        };
        Ok(Known { name: Name { next, start: next, low: 1, iat: 0, jti: String::new(), exp: 0, fresh: String::new() }, new: true })
    }

    /// All that a send is decided on.
    async fn seen(&self, new: &Sending) -> Result<Seen, Fault> {
        let from = &new.body.from;
        let mut keys = vec![send_key(from, &new.client_id), name_key(from)];
        for to in &new.body.to {
            keys.extend([name_key(to), pair_key(from, to)]);
        }
        keys.extend(new.re.map(|number| box_key(from, number)));
        let mut items = self.items(keys).await?.into_iter();
        let mut next = || items.next().flatten();
        let before = before_of(next().as_ref(), &new.hash)?;
        let me = self.known(from, next()).await?;
        let mut to = Vec::new();
        for name in &new.body.to {
            let (item, pair) = (next(), next());
            to.push(Receiver { name: name.clone(), known: self.known(name, item).await?, pair: Pair::of(pair.as_ref(), new.body.at)? });
        }
        Ok(Seen { before, me, to, answered: next() })
    }
}

/// The highest number that a key has room for.
const NUMBER_MAX: u64 = 999_999_999_999;

/// Why a change is not repeated any more.
#[derive(Debug)]
enum Stop {
    Busy,
    Fault(Fault),
}

impl From<NotWritten> for Stop {
    fn from(why: NotWritten) -> Stop {
        match why {
            NotWritten::Fault(fault) => Stop::Fault(fault),
            NotWritten::Lost(_) | NotWritten::Conflict => Stop::Busy,
        }
    }
}

impl From<Stop> for Fault {
    fn from(stop: Stop) -> Fault {
        match stop {
            Stop::Busy => Fault::Unavailable,
            Stop::Fault(fault) => fault,
        }
    }
}

impl From<Stop> for NotSent {
    fn from(stop: Stop) -> NotSent {
        match stop {
            Stop::Busy => NotSent::Busy,
            Stop::Fault(fault) => NotSent::Fault(fault),
        }
    }
}

impl From<Stop> for NotReported {
    fn from(stop: Stop) -> NotReported {
        match stop {
            Stop::Busy => NotReported::Busy,
            Stop::Fault(fault) => NotReported::Fault(fault),
        }
    }
}

impl From<Fault> for NotSent {
    fn from(fault: Fault) -> NotSent {
        NotSent::Fault(fault)
    }
}

impl From<Fault> for NotReported {
    fn from(fault: Fault) -> NotReported {
        NotReported::Fault(fault)
    }
}

/// Whether the write may have happened although nobody said so.
fn unsure(why: &NotWritten) -> bool {
    *why == NotWritten::Fault(Fault::Unavailable)
}

/// The repeats of one change.
struct Rounds {
    done: u32,
    until: Instant,
}

impl Rounds {
    fn begin() -> Rounds {
        Rounds { done: 0, until: Instant::now() + REPEATS_FOR }
    }

    /// After a write that was not confirmed: a short random pause, longer each time, and the caller reads and writes again.
    /// An error if that was done often enough or cannot help.
    async fn again(&mut self, why: NotWritten) -> Result<(), Stop> {
        let hopeless = matches!(&why, NotWritten::Fault(fault) if *fault != Fault::Unavailable);
        if hopeless || self.done == REPEATS || (self.done > 0 && Instant::now() >= self.until) {
            return Err(why.into());
        }
        let mut random = [0; 2];
        // Without random bytes the pause is the longest one.
        let share = aws_lc_rs::rand::fill(&mut random).map_or(u16::MAX, |()| u16::from_be_bytes(random));
        let most = Duration::from_millis(40 << self.done);
        tokio::time::sleep(most * u32::from(share) / u32::from(u16::MAX)).await;
        self.done += 1;
        Ok(())
    }
}

/// A name with the way to change its item.
struct Known {
    name: Name,
    /// The table has no item yet.
    new: bool,
}

impl Known {
    /// Writes `set`, which made `after` out of this, under the conditions `when`; the whole item if there is none.
    fn change(&self, name: &str, after: Name, mut set: Vec<(&'static str, Value)>, mut when: Vec<When>, now: u64) -> Write {
        if self.new {
            let numbers = [("next", after.next), ("start", after.start), ("low", after.low), ("iat", after.iat), ("exp", after.exp)];
            set = numbers.map(|(name, n)| (name, Value::N(n))).into();
            set.extend([("jti", Value::S(after.jti)), ("fresh", Value::S(after.fresh))]);
            when = vec![When::New];
        }
        set.push(("ttl", Value::N(now + NAME_KEEP_S)));
        Write::Update { key: name_key(name), set, remove: Vec::new(), when }
    }

    /// Gives out its next number.
    fn take(&self, name: &str, now: u64) -> Write {
        let next = self.name.next + 1;
        let when = vec![When::Is("next", Value::N(self.name.next)), When::Is("start", Value::N(self.name.start))];
        self.change(name, Name { next, ..self.name.clone() }, vec![("next", Value::N(next))], when, now)
    }
}

/// A receiver as a send finds it.
struct Receiver {
    name: String,
    known: Known,
    pair: Pair,
}

/// What a send finds.
struct Seen {
    before: Before,
    me: Known,
    to: Vec<Receiver>,
    /// The sender's entry with the number that the message answers.
    answered: Option<Item>,
}

/// One direction, from a sender to a receiver.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Pair {
    /// The clock hour of the count.
    hour: u64,
    /// Messages in it.
    count: u64,
    /// Since when it rests; 0 if it does not.
    paused: u64,
    /// The message that this pause began with, so that a send knows its own one again.
    by: String,
    /// Messages there that are not at their end, of those that were stored at `since` or later.
    open: u64,
    since: u64,
    /// The end of the item, 30 days after the last send.
    ttl: u64,
    /// What the item held: nothing if there was none.
    was: Option<[(&'static str, u64); 4]>,
}

/// What one more message does to a direction.
#[derive(Debug, PartialEq, Eq)]
enum Turn {
    /// It goes, and this is the direction then.
    Goes(Pair),
    /// It would be one too many in this hour: the direction rests from now on.
    Begins(Pair),
    /// The direction rests until then.
    Rests(u64),
    /// Too many wait there.
    Full,
}

impl Pair {
    fn of(item: Option<&Item>, at: u64) -> Result<Pair, Fault> {
        let Some(item) = item else { return Ok(Pair { since: at, ..Pair::default() }) };
        let read = |name| number(item, name).ok_or(Fault::Malformed);
        let (hour, count, paused, open, ttl) = (read("hour")?, read("count")?, read("paused")?, read("open")?, read("ttl")?);
        let was = Some([("hour", hour), ("count", count), ("paused", paused), ("open", open)]);
        let pair = Pair { hour, count, paused, by: text(item, "by").unwrap_or_default().into(), open, since: read("since")?, ttl, was };
        // 7 days after the last send all that it counted has expired, also if no sweep was there to write that down.
        let over = ttl.saturating_sub(KEEP_S) + WAIT_S <= at;
        Ok(if over { Pair { open: 0, since: at, ..pair } } else { pair })
    }

    /// One more message at `at`. A pause ends by itself, or when the owner lifted it after it began; the count begins at 1
    /// then. A lift that lies in the future is an owner's typing error and lifts nothing.
    fn one_more(&self, at: u64, per_hour: u32, lifted: Option<u64>) -> Turn {
        let rests = self.paused > 0 && at < self.paused + PAUSE_S;
        if rests && !lifted.is_some_and(|l| l > self.paused && l <= at + CLOCK_SKEW_S) {
            return Turn::Rests(self.paused + PAUSE_S);
        }
        let hour = at / HOUR_S;
        let count = if self.paused == 0 && self.hour == hour { self.count + 1 } else { 1 };
        if count > u64::from(per_hour) {
            return Turn::Begins(Pair { paused: at, ..self.clone() });
        }
        if self.open >= u64::from(WAITING_MAX) {
            return Turn::Full;
        }
        // Sends that run at the same time do not end in the order of their times.
        let (since, ttl) = (self.since.min(at), self.ttl.max(at + KEEP_S));
        Turn::Goes(Pair { hour, count, paused: 0, by: String::new(), open: self.open + 1, since, ttl, was: self.was })
    }

    /// Makes `new` of it, if it is still as it was read.
    fn change(&self, from: &str, to: &str, new: Pair) -> Write {
        let numbers = [("hour", new.hour), ("count", new.count), ("paused", new.paused), ("open", new.open), ("since", new.since), ("ttl", new.ttl)];
        let mut set: Vec<_> = numbers.map(|(name, n)| (name, Value::N(n))).into();
        set.push(("by", Value::S(new.by)));
        let when = self.was.map_or(vec![When::New], |was| was.map(|(name, n)| When::Is(name, Value::N(n))).into());
        Write::Update { key: pair_key(from, to), set, remove: Vec::new(), when }
    }
}

/// The receiver's number of the message that `new` answers. None if that is no message between these two that the sender
/// still has.
fn reference(seen: &Seen, new: &Sending) -> Option<u64> {
    let [receiver] = &seen.to[..] else { return None };
    let item = seen.answered.as_ref()?;
    let entry = entry_of(item).filter(|e| e.lives(seen.me.name.start, new.body.at))?;
    match entry.side {
        Side::In if entry.from == receiver.name => number(item, "n"),
        Side::In => None,
        Side::Out => entry.to.iter().find(|(name, _)| *name == receiver.name).map(|(_, number)| *number),
    }
}

/// The transaction: the sender's number, entry and client id, and for each receiver its number, its entry and the
/// direction.
fn placing(new: &Sending, seen: &Seen, pairs: Vec<Pair>, reference: Option<u64>) -> (Placed, Vec<Write>) {
    let (body, at) = (&new.body, new.body.at);
    let (n, json) = (seen.me.name.next, json_len(&body.text));
    let placed = Placed { id: new.id.clone(), number: n, at, to: seen.to.iter().map(|r| (r.name.clone(), r.known.name.next)).collect() };
    let entry = |name: &str, number: u64, dir: &str, re: Option<u64>| {
        let mut item = item(
            box_key(name, number),
            [
                ("dir", s(dir)),
                ("id", s(&new.id)),
                ("from", s(&body.from)),
                ("kind", s(kind_word(body.kind))),
                ("size", Value::N(body.text.len() as u64)),
                ("json", Value::N(json)),
                ("files", Value::N(body.files.len() as u64)),
                ("at", Value::N(at)),
                ("ttl", Value::N(at + KEEP_S)),
            ],
        );
        item.extend(re.map(|re| ("re".to_string(), Value::N(re))));
        item
    };
    let mut own = entry(&body.from, n, "out", new.re);
    own.insert("to".into(), numbered(&placed.to));
    let known = item(
        send_key(&body.from, &new.client_id),
        [("id", s(&new.id)), ("n", Value::N(n)), ("to", numbered(&placed.to)), ("hash", s(&new.hash)), ("at", Value::N(at)), ("ttl", Value::N(at + SEND_KEEP_S))],
    );
    let mut writes = vec![seen.me.take(&body.from, at), Write::Put { item: own, when: vec![When::New] }, Write::Put { item: known, when: vec![When::New] }];
    for (to, pair) in seen.to.iter().zip(pairs) {
        // A reference to what an earlier holder of the name got is nothing to this one.
        let mut theirs = entry(&to.name, to.known.name.next, "in", reference.filter(|n| *n >= to.known.name.start));
        theirs.extend([
            ("n".into(), Value::N(n)),
            ("state".into(), s(state_word(State::Stored))),
            ("since".into(), Value::N(at)),
            ("handed".into(), Value::Bool(false)),
        ]);
        writes.extend([to.known.take(&to.name, at), Write::Put { item: theirs, when: vec![When::New] }, to.pair.change(&body.from, &to.name, pair)]);
    }
    (placed, writes)
}

fn body_write(new: &Sending) -> Write {
    let body = &new.body;
    let file = |f: &Kept| {
        let parts = [("name", s(&f.name)), ("size", Value::N(f.size)), ("sha256", s(&f.sha256)), ("key", s(&f.key)), ("version", s(&f.version))];
        Value::M(parts.map(|(name, value)| (name.to_string(), value)).into())
    };
    let item = item(
        body_key(&new.id),
        [
            ("from", s(&body.from)),
            ("to", Value::L(body.to.iter().map(|n| s(n)).collect())),
            ("kind", s(kind_word(body.kind))),
            ("text", s(&body.text)),
            ("files", Value::L(body.files.iter().map(file).collect())),
            ("at", Value::N(body.at)),
            ("ttl", Value::N(body.at + KEEP_S)),
        ],
    );
    Write::Put { item, when: Vec::new() }
}

// Keys and values.

fn key(pk: impl Into<String>, sk: impl Into<String>) -> Key {
    Key { pk: pk.into(), sk: sk.into() }
}

fn name_key(name: &str) -> Key {
    key("NAMES", name)
}

fn box_key(name: &str, number: u64) -> Key {
    key(format!("BOX#{name}"), format!("N#{number:012}"))
}

fn body_key(id: &str) -> Key {
    key(format!("MSG#{id}"), "BODY")
}

fn send_key(name: &str, client_id: &str) -> Key {
    key(format!("SEND#{name}"), client_id)
}

fn pair_key(from: &str, to: &str) -> Key {
    key(format!("PAIR#{from}#{to}"), "P")
}

fn upload_key(name: &str, upload: &str) -> Key {
    key(format!("UPLOAD#{name}"), upload)
}

fn s(text: &str) -> Value {
    Value::S(text.into())
}

fn item<const N: usize>(key: Key, values: [(&str, Value); N]) -> Item {
    let mut item = Item::from(values.map(|(name, value)| (name.to_string(), value)));
    item.extend([("pk".to_string(), Value::S(key.pk)), ("sk".to_string(), Value::S(key.sk))]);
    item
}

fn numbered(names: &[(String, u64)]) -> Value {
    let one = |(name, n): &(String, u64)| Value::M(Item::from([("name".to_string(), s(name)), ("n".to_string(), Value::N(*n))]));
    Value::L(names.iter().map(one).collect())
}

fn text<'a>(item: &'a Item, name: &str) -> Option<&'a str> {
    match item.get(name) {
        Some(Value::S(text)) => Some(text),
        _ => None,
    }
}

/// A number of ours is far below 2^60. A higher one cannot be read, so no sum overflows.
fn number(item: &Item, name: &str) -> Option<u64> {
    match item.get(name) {
        Some(Value::N(n)) if *n < 1 << 60 => Some(*n),
        _ => None,
    }
}

fn yes(item: &Item, name: &str) -> Option<bool> {
    match item.get(name) {
        Some(Value::Bool(yes)) => Some(*yes),
        _ => None,
    }
}

fn list<T>(item: &Item, name: &str, one: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
    match item.get(name) {
        Some(Value::L(values)) => values.iter().map(one).collect(),
        _ => None,
    }
}

fn numbers(item: &Item, name: &str) -> Option<Vec<(String, u64)>> {
    list(item, name, |v| match v {
        Value::M(one) => Some((text(one, "name")?.into(), number(one, "n")?)),
        _ => None,
    })
}

/// An entry's number, from its key.
fn number_of(item: &Item) -> Option<u64> {
    text(item, "sk")?.strip_prefix("N#")?.parse().ok().filter(|n| *n <= NUMBER_MAX)
}

fn name_of(item: &Item) -> Result<Name, Fault> {
    let read = || {
        let n = |name| number(item, name);
        let fresh = text(item, "fresh").unwrap_or_default().into();
        Some(Name { next: n("next")?, start: n("start")?, low: n("low")?, iat: n("iat")?, jti: text(item, "jti")?.into(), exp: n("exp")?, fresh })
    };
    read().ok_or(Fault::Malformed)
}

fn before_of(item: Option<&Item>, hash: &str) -> Result<Before, Fault> {
    let Some(item) = item else { return Ok(Before::Nothing) };
    if text(item, "hash").ok_or(Fault::Malformed)? != hash {
        return Ok(Before::Other);
    }
    let read = || Some(Placed { id: text(item, "id")?.into(), number: number(item, "n")?, at: number(item, "at")?, to: numbers(item, "to")? });
    read().map(Before::Same).ok_or(Fault::Malformed)
}

/// An entry as the table holds it, whatever the time.
fn entry_of(item: &Item) -> Option<Entry> {
    let at = number(item, "at")?;
    let (side, to, state, since, handed) = match text(item, "dir")? {
        "in" => (Side::In, Vec::new(), state_of(text(item, "state")?), number(item, "since")?, yes(item, "handed")?),
        "out" => (Side::Out, numbers(item, "to")?, State::Stored, at, false),
        _ => return None,
    };
    Some(Entry {
        number: number_of(item)?,
        side,
        id: text(item, "id")?.into(),
        from: text(item, "from")?.into(),
        to,
        kind: kind_of(text(item, "kind")?),
        size: number(item, "size")?,
        json: number(item, "json")?,
        files: number(item, "files")?.try_into().ok()?,
        re: number(item, "re"),
        state,
        since,
        at,
        handed,
    })
}

fn body_of(item: &Item) -> Option<Body> {
    let name = |v: &Value| match v {
        Value::S(name) => Some(name.clone()),
        _ => None,
    };
    let file = |v: &Value| match v {
        Value::M(f) => Some(Kept {
            name: text(f, "name")?.into(),
            size: number(f, "size")?,
            sha256: text(f, "sha256")?.into(),
            key: text(f, "key")?.into(),
            version: text(f, "version")?.into(),
        }),
        _ => None,
    };
    Some(Body {
        from: text(item, "from")?.into(),
        to: list(item, "to", name)?,
        kind: kind_of(text(item, "kind")?),
        text: text(item, "text")?.into(),
        files: list(item, "files", file)?,
        at: number(item, "at")?,
    })
}

/// Whether the message may still be taken. A state that a newer relay wrote is not touched and not given out.
fn open(state: State) -> bool {
    matches!(state, State::Stored | State::Handed | State::WaitingOwner)
}

impl Entry {
    fn waits(&self) -> bool {
        self.side == Side::In && open(self.state)
    }

    /// Whether its name still has it.
    fn lives(&self, start: u64, now: u64) -> bool {
        self.number >= start && self.at + KEEP_S > now
    }

    /// As it stands at `now`: expired from the second on in which it waited for 7 days.
    fn at_time(mut self, now: u64) -> Entry {
        let end = self.at + WAIT_S;
        if self.waits() && end <= now {
            (self.state, self.since) = (State::Expired, end);
        }
        self
    }
}

const KINDS: [(&str, Kind); 3] = [("text", Kind::Text), ("markdown", Kind::Markdown), ("json", Kind::Json)];

const STATES: [(&str, State); 6] = [
    ("stored", State::Stored),
    ("handed", State::Handed),
    ("waiting_owner", State::WaitingOwner),
    ("confirmed", State::Confirmed),
    ("failed", State::Failed),
    ("expired", State::Expired),
];

fn kind_word(kind: Kind) -> &'static str {
    KINDS.iter().find(|(_, k)| *k == kind).map_or("unknown", |(word, _)| word)
}

fn kind_of(word: &str) -> Kind {
    KINDS.iter().find(|(w, _)| *w == word).map_or(Kind::Unknown, |(_, kind)| *kind)
}

fn state_word(state: State) -> &'static str {
    STATES.iter().find(|(_, s)| *s == state).map_or("unknown", |(word, _)| word)
}

fn state_of(word: &str) -> State {
    STATES.iter().find(|(w, _)| *w == word).map_or(State::Unknown, |(_, state)| *state)
}

/// The bytes of `text` as JSON writes it, its quotes included.
fn json_len(text: &str) -> u64 {
    let one = |b: u8| match b {
        b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
        0..=0x1f => 6,
        _ => 1,
    };
    2 + text.bytes().map(one).sum::<u64>()
}

#[cfg(test)]
mod tests;
