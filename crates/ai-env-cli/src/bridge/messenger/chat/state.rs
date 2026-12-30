//! Handing messages over to Claude, as decisions alone: what happened comes in, what is to be done comes out. No I/O, no
//! task and no clock in here.
//!
//! The pump has one [`HandOver`] for as long as the chat has its name. It calls [`HandOver::on`] at everything below, with
//! the facts of that moment, and does what the answer says, in its order, before it goes on.
//!
//! | [`Input`] | when | who tells it |
//! |---|---|---|
//! | `Head`, `Withdrawn`, `Connected`, `Elsewhere` | as they come | the listener's task ([`super::listen`]) |
//! | `Heard` | [`heard`] made something of a frame of the running Claude, after `HostState::restore_resent` | the pump |
//! | `Fetched`, `Reported` | the call that `Fetch` or `Report` asked for has ended, once for each | the call's task |
//! | `Stop` | Cursor's `interrupt` is about to be written to Claude, or to be kept for the next process | the pump |
//! | `SendNow` | the same for an `interrupt` with `send_now`, which lets a line of the owner's go first | the pump |
//! | `OwnerWrote` | a line that the owner wrote himself came from Cursor | the pump |
//! | `Ended` | Claude's process or its VM is gone; before anything reads the list of open lines for a move | the pump |
//! | `Look` | a fact changed, or the time of [`HandOver::wake_at`] has come | the pump |
//!
//! Every input can come at any time and in any order: what no longer fits is passed over.
//!
//! What a message goes through: it waits; it is prepared (Claude answers `mcp_status`, so it is awake; the text is fetched;
//! the relay has `handed`); it is given; it is taken (`started`); the turn's `result` ends it. Until it is given, anything
//! that speaks against it puts it back, and nothing has happened.
use crate::bridge::hoststate::{lifecycle, Life};
use crate::bridge::messenger::client::Failure;
use crate::bridge::messenger::envelope;
use crate::bridge::workspace::snapshot::human_bytes;
use crate::wire::claude::ChildFrame;
use crate::wire::ratelimit::{parse_info, parse_limit_result, LimitHit, RateLimitInfo};
use ai_env_messenger::wire::{Code, Delivery, State};
use bytes::Bytes;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Handed over and not at their end.
pub const GIVEN_MAX: usize = 8;
/// How often the account's limit may put one message back.
const LIMITS_MAX: u8 = 3;
/// After so many failures in a row a message lets the others go first.
const FAILURES: u8 = 3;
/// How long a parked VM may take to wake up and answer.
const AWAKE: Duration = Duration::from_secs(120);
/// Before the relay is asked again. For a message that is to be given the pause doubles each time, up to two hours: each
/// try wakes the VM up. A line of the owner's ends it, because that wakes the VM anyway, and so does a new message, which the
/// relay has not failed to serve yet. The listener's next connection ends it too and begins anew, but only once until the
/// owner writes or a message was given: a relay that comes and goes and serves none would else wake the VM at every connection.
const PAUSE: Duration = Duration::from_secs(30);
const DOUBLED_MAX: u32 = 8;
/// A line still waits so long after a turn's end, and nothing else is open: Claude is asked about it.
const SILENT: Duration = Duration::from_secs(300);
/// How long the relay does not hear that a message has failed which the owner stopped. When he closes the chat's tab Cursor
/// presses Stop first and closes the chat right after it: then nothing has failed, and the message comes again.
const CLOSES: Duration = Duration::from_secs(2);
/// Taken, as Claude says when it is asked, but no frame said so: its turn's end may have passed unseen.
const UNSEEN: Duration = Duration::from_secs(3_600);
/// A limit without a time, and the shortest and the longest that is believed.
const LIMIT_S: (u64, u64, u64) = (3_600, 60, 7 * 86_400);
/// While the Mac sleeps the timers stand still, the limit's end does not: it is looked at so often.
const LIMIT_LOOK: Duration = Duration::from_secs(600);

/// The time of an input: `at` for what is waited for, `unix` for what Claude names.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    /// `tokio::time::Instant::now().into_std()`.
    pub at: Instant,
    pub unix: u64,
}

/// What the pump knows at this moment.
#[derive(Debug, Clone, Copy, Default)]
pub struct Facts<'a> {
    /// A Claude process is there that lines are written to.
    pub running: bool,
    /// A message may be given now: Claude runs, it has answered `initialize`, its link is up, no move, switch, replay or
    /// close is under way, and no line of Cursor's is held. A parked chat is ready.
    pub ready: bool,
    /// A `can_use_tool` waits for the owner's answer.
    pub question: bool,
    /// The VM is lost, nothing was open, and the chat moves with the owner's next line.
    pub lost: bool,
    /// A line of the owner's is open (`HostState::owner_waits`).
    pub owner_waits: bool,
    /// Cursor closes the chat, or this program ends for another reason: what Claude has breaks off without a fault of its
    /// own, and whoever opens the chat again gets it again.
    pub closing: bool,
    /// Which account Claude runs with, by any mark that changes with it.
    pub account: Option<&'a str>,
}

/// What happened.
#[derive(Debug, Clone)]
pub enum Input {
    /// A message that is not at its end; `again`: some program was given it before.
    Head { number: u64, from: String, again: bool },
    /// The relay took it back.
    Withdrawn { number: u64 },
    /// The relay is there again; what is not at its end follows as `Head`.
    Connected,
    /// Another program receives for this name now. It gets every message that is not at its end, so here nothing more is
    /// handed over until `Connected`; what Claude has goes on to its end.
    Elsewhere,
    Heard(Heard),
    Fetched { number: u64, answer: Result<Delivery, Failure> },
    Reported { number: u64, state: State, answer: Result<State, Failure> },
    Stop,
    /// A line of the owner's is to go before what waits. Claude says what it makes of it ([`Heard::SentNow`]): as a rule it ends
    /// the running turn, and the message that it works on has failed. What it has not taken lies before that line in the queue:
    /// Claude gives it back, and it is handed over again at once.
    SendNow,
    OwnerWrote,
    Ended,
    Look,
}

/// What a frame of Claude's says to this part.
#[derive(Debug, Clone)]
pub enum Heard {
    /// What became of a user line.
    Life { uuid: String, state: Life },
    /// The end of a turn; `limit` when the account's limit ended it.
    Result { uuids: Vec<String>, ok: bool, limit: Option<LimitHit> },
    /// The answer to a request of this part; `cancelled` when it says so.
    Answer { id: String, cancelled: bool },
    /// The answer to a "Send now"; whether the running turn ends for it. Else that turn goes on: it takes the line in, or the
    /// line did not wait any more.
    SentNow { ended: bool },
    /// The service refused the running turn; the result that follows may not say until when.
    Refused(RateLimitInfo),
}

/// Reads a frame. An answer (`ChildFrame::ControlResponse`) is worth reading only when `HostState` swallowed it as this
/// wrapper's own (`Swallowed::Own`).
pub fn heard(frame: &ChildFrame<'_>, line: &[u8]) -> Option<Heard> {
    match frame {
        ChildFrame::Result { subtype, is_error, user_message_uuid, user_message_uuids, .. } => {
            let uuids = user_message_uuids.iter().chain(user_message_uuid).map(ToString::to_string).collect();
            let ok = !is_error && !subtype.as_deref().is_some_and(|s| s.starts_with("error"));
            Some(Heard::Result { uuids, ok, limit: if *is_error { parse_limit_result(line) } else { None } })
        }
        ChildFrame::ControlResponse { request_id: Some(id), .. } => {
            let v = serde_json::from_slice::<serde_json::Value>(line).unwrap_or_default();
            let answer = &v["response"]["response"];
            Some(match answer["send_now"].as_str() {
                Some(what) => Heard::SentNow { ended: what == "stopped" },
                None => Heard::Answer { id: id.to_string(), cancelled: answer["cancelled"] == true },
            })
        }
        ChildFrame::RateLimit { info: Some(info) } => parse_info(info.get()).filter(|i| i.status == Some("rejected")).map(Heard::Refused),
        ChildFrame::Other => lifecycle(line).map(|(uuid, state)| Heard::Life { uuid, state }),
        _ => None,
    }
}

/// What is to be done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Do {
    /// Write `HostState::own_status(id)` to Claude.
    Ask { id: String },
    /// `Client::get(number)`, then `Input::Fetched`.
    Fetch { number: u64 },
    /// `Client::report(number, state)`, then `Input::Reported`. There is at most one at a time for each message.
    Report { number: u64, state: State },
    /// `HostState::own_line(uuid, again)`, then write `line` to Claude. `again` is the text for a move, which says that the
    /// message was handed over before.
    Give { uuid: String, line: Bytes, again: Bytes },
    /// Write `HostState::own_cancel(id, uuid)` to Claude: before the `interrupt` of a `Stop` or a `SendNow`, or for a line of
    /// which nothing was heard for too long.
    Cancel { id: String, uuid: String },
    /// `HostState::retire_own(uuid)`: the line is open no longer, and the session is told anew whether it is quiet.
    Retire { uuid: String },
    /// One line for the owner in Cursor.
    Note(String),
}

/// One message.
#[derive(Debug)]
struct Message {
    from: String,
    stage: Stage,
    /// It was written to Claude before, by this program or another: its next text says so.
    again: bool,
    /// A process worked on it that is gone. The next one may not know what was done.
    begun: bool,
    /// Cursor has its line.
    shown: bool,
    /// The relay took it back while Claude had it.
    withdrawn: bool,
    /// How often the account's limit put it back, and how often in a row the relay did not serve it.
    limits: u8,
    failures: u8,
    /// What the relay should have, has, and is being told; and when to try again.
    want: Option<State>,
    told: Option<State>,
    telling: Option<State>,
    tell_at: Option<Instant>,
}

#[derive(Debug)]
enum Stage {
    Waiting,
    Given(Given),
    /// Only its end is still to be reported.
    Ended,
}

/// A line that Claude has.
#[derive(Debug, Clone)]
struct Given {
    uuid: String,
    taken: bool,
    /// The owner ended it while Claude had it, with Stop or with a "Send now" that ended the turn: it has failed if the work has
    /// begun, in this process or in one before it, and waits if not.
    over: bool,
    /// He pressed "Send now", and Claude has not said what it makes of it. What it has not taken waits, for his line goes first.
    pressed: bool,
    /// It was a Stop, which can be the first word of a chat that closes.
    stopped: bool,
    /// Something should have been heard of it by then.
    until: Option<Instant>,
}

/// The one message that is being prepared.
#[derive(Debug)]
struct Preparing {
    number: u64,
    step: Step,
}

#[derive(Debug)]
enum Step {
    /// Claude is asked for a sign of life.
    Awake { id: String, until: Instant },
    Fetching,
    /// The relay is told `handed`.
    Reporting(Box<Delivery>),
}

/// The account's limit: over at one of the two times, or with another account.
#[derive(Debug)]
struct Limit {
    at: Instant,
    unix: u64,
    account: Option<String>,
}

/// The messages of one name in one chat.
pub struct HandOver {
    fresh: Box<dyn FnMut() -> String>,
    messages: BTreeMap<u64, Message>,
    preparing: Option<Preparing>,
    /// The cancels that Claude has not answered: request, and the line it is about. And how many "Send now" have no answer.
    cancels: BTreeMap<String, String>,
    send_nows: usize,
    /// The owner pressed Stop and has written nothing since; and whether he was told what waits.
    stopped: bool,
    stop_shown: bool,
    /// Another program receives for this name.
    elsewhere: bool,
    limit: Option<Limit>,
    refused: Option<RateLimitInfo>,
    /// The preparation failed, so often in a row: nothing is prepared before. And whether a new connection has ended such a
    /// pause since a message was given or the owner wrote.
    pause: Option<Instant>,
    failed: u32,
    hurried: bool,
    /// Whose messages were said to wait for the owner's next line, since the VM was lost.
    lost_shown: BTreeSet<String>,
    wake: Option<Instant>,
}

impl HandOver {
    /// `fresh` makes a uuid that nobody ever used.
    pub fn new(fresh: Box<dyn FnMut() -> String>) -> HandOver {
        HandOver {
            fresh,
            messages: BTreeMap::new(),
            preparing: None,
            cancels: BTreeMap::new(),
            send_nows: 0,
            stopped: false,
            stop_shown: false,
            elsewhere: false,
            limit: None,
            refused: None,
            pause: None,
            failed: 0,
            hurried: false,
            lost_shown: BTreeSet::new(),
            wake: None,
        }
    }

    /// When to call with [`Input::Look`], if nothing else happens before.
    pub fn wake_at(&self) -> Option<Instant> {
        self.wake
    }

    /// Is a message open that a lost process worked on?
    pub fn begun(&self) -> bool {
        self.messages.values().any(|m| m.begun && !matches!(m.stage, Stage::Ended))
    }

    /// The chat gives its name up: what is still to be done, whose answers nobody needs. What Claude has not taken is taken
    /// back and stays with the relay for the name's next chat; the work that has begun counts as broken off. And the lines that
    /// Claude works on all the same: each stays open until the next turn's end, or until its process has ended.
    pub fn leave(mut self, facts: Facts<'_>) -> (Vec<Do>, Vec<String>) {
        let (mut out, mut works) = (Vec::new(), Vec::new());
        for (number, m) in &mut self.messages {
            match &m.stage {
                Stage::Given(g) => {
                    m.want = (g.taken || m.begun).then_some(State::Failed);
                    if g.taken {
                        works.push(g.uuid.clone());
                    } else {
                        if facts.running {
                            out.push(Do::Cancel { id: (self.fresh)(), uuid: g.uuid.clone() });
                        }
                        out.push(Do::Retire { uuid: g.uuid.clone() });
                    }
                }
                Stage::Waiting => m.want = None,
                Stage::Ended => {}
            }
            out.extend(m.want.filter(|w| w.is_final()).map(|state| Do::Report { number: *number, state }));
        }
        (out, works)
    }

    /// Something happened.
    pub fn on(&mut self, now: Now, facts: Facts<'_>, input: Input) -> Vec<Do> {
        let mut out = Vec::new();
        // The facts may be newer than the last input.
        self.hold(now, facts);
        match input {
            Input::Head { number, from, again } => match self.messages.get_mut(&number) {
                // The relay names what is not at its end after every new connection: this one is in work here.
                Some(m) => m.withdrawn = false,
                None => {
                    self.messages.insert(number, Message::new(from, again));
                    self.pause = None;
                }
            },
            Input::Withdrawn { number } => match self.messages.get_mut(&number) {
                Some(Message { stage: Stage::Waiting, .. }) => self.forget(number),
                Some(m) => m.withdrawn = true,
                None => {}
            },
            Input::Connected => {
                self.elsewhere = false;
                let anew = self.failed > 0 && !self.hurried;
                if anew {
                    (self.pause, self.failed, self.hurried) = (None, 0, true);
                }
                for m in self.messages.values_mut() {
                    // The wait for a close goes on ([`CLOSES`]).
                    m.tell_at = m.tell_at.filter(|t| *t <= now.at + CLOSES);
                    if anew {
                        m.failures = 0;
                    }
                }
            }
            Input::Elsewhere => self.elsewhere = true,
            Input::Heard(heard) => self.heard(now, facts, heard, &mut out),
            Input::Fetched { number, answer } => self.fetched(now, number, answer),
            Input::Reported { number, state, answer } => self.reported(now, number, state, answer, &mut out),
            Input::Stop | Input::SendNow => {
                let stop = matches!(input, Input::Stop);
                if stop {
                    (self.stopped, self.stop_shown) = (true, false);
                } else if facts.running {
                    self.send_nows += 1;
                }
                for (number, g) in self.given() {
                    match self.messages.get_mut(&number).and_then(Message::given) {
                        Some(g) if stop => (g.over, g.stopped) = (true, true),
                        Some(g) => g.pressed = true,
                        None => {}
                    }
                    if !facts.running && stop {
                        self.stop(now, number, &mut out);
                    } else if !facts.running {
                        self.back(number, &mut out);
                    } else if !g.taken {
                        self.cancel(number, &mut out);
                    }
                }
            }
            Input::OwnerWrote => (self.stopped, self.pause, self.hurried) = (false, None, false),
            Input::Ended => {
                self.cancels.clear();
                (self.send_nows, self.refused) = (0, None);
                self.put_back();
                for (number, was) in self.given() {
                    if was.over || (was.pressed && was.taken) {
                        // It starts no move and does not begin again after one, also when the owner has written since.
                        self.stop(now, number, &mut out);
                    } else if was.pressed {
                        // It never lies before the line that he let go first.
                        self.back(number, &mut out);
                    } else if let Some(m) = self.messages.get_mut(&number) {
                        m.begun |= was.taken;
                        m.stage = Stage::Given(Given { taken: false, until: None, ..was });
                    }
                }
            }
            Input::Look => {}
        }
        self.settle(now, facts, &mut out);
        out
    }

    fn heard(&mut self, now: Now, facts: Facts<'_>, heard: Heard, out: &mut Vec<Do>) {
        match heard {
            Heard::Refused(info) => self.refused = Some(info),
            Heard::Life { uuid, state } => {
                if matches!(state, Life::Started | Life::Cancelled) {
                    // Which of the two it is, the answer to a cancel says too.
                    self.cancels.retain(|_, asked| *asked != uuid);
                }
                let Some((number, g)) = self.of_line(&uuid) else { return };
                match state {
                    Life::Started => (g.taken, g.until) = (true, None),
                    // A turn that was stopped ends with its result, and this comes after it: taken, it is the end all the same.
                    Life::Cancelled if g.taken => self.end(now, number, State::Failed, out),
                    Life::Cancelled => self.given_back(now, number, out),
                    // Read, but not taken; and `completed` is no end: it comes long before the turn's.
                    Life::Queued | Life::Completed => {}
                }
            }
            Heard::Answer { id, cancelled } => {
                if let Some(uuid) = self.cancels.remove(&id) {
                    let Some((number, g)) = self.of_line(&uuid) else { return };
                    match (g.taken, cancelled) {
                        (true, _) => {}
                        (false, true) => self.given_back(now, number, out),
                        (false, false) => (g.taken, g.until) = (true, Some(now.at + UNSEEN)),
                    }
                } else if let Some(p) = self.preparing.as_mut().filter(|p| matches!(&p.step, Step::Awake { id: asked, .. } if *asked == id)) {
                    p.step = Step::Fetching;
                    out.push(Do::Fetch { number: p.number });
                }
            }
            Heard::SentNow { ended } => {
                self.send_nows = self.send_nows.saturating_sub(1);
                for g in self.messages.values_mut().filter_map(Message::given) {
                    if ended {
                        g.over |= std::mem::take(&mut g.pressed);
                    } else if self.send_nows == 0 {
                        // Its turn goes on, or its own is still to come: a VM that is lost takes it along.
                        g.pressed = false;
                    }
                }
            }
            Heard::Result { uuids, ok, limit } => {
                let refused = self.refused.take();
                let limit = limit.map(|hit| hit.or_event(refused.as_ref()));
                if let Some(hit) = &limit {
                    let (unknown, min, max) = LIMIT_S;
                    let wait = hit.resets_at.map_or(unknown, |t| t.saturating_sub(now.unix)).clamp(min, max);
                    self.limit = Some(Limit { at: now.at + Duration::from_secs(wait), unix: now.unix + wait, account: facts.account.map(str::to_string) });
                } else if ok {
                    self.limit = None;
                }
                for (number, _) in self.given() {
                    let Some(m) = self.messages.get_mut(&number) else { continue };
                    let Some(g) = m.given() else { continue };
                    if !g.taken && !uuids.contains(&g.uuid) {
                        // What waits is taken at once after a turn's end.
                        g.until = Some(now.at + SILENT);
                    } else if limit.is_some() && m.limits < LIMITS_MAX {
                        m.limits += 1;
                        self.back(number, out);
                    } else {
                        self.end(now, number, if ok && limit.is_none() { State::Confirmed } else { State::Failed }, out);
                    }
                }
            }
        }
    }

    fn fetched(&mut self, now: Now, number: u64, answer: Result<Delivery, Failure>) {
        let Some(p) = self.preparing.as_mut().filter(|p| p.number == number && matches!(p.step, Step::Fetching)) else { return };
        let Some(m) = self.messages.get_mut(&number) else { return };
        match answer {
            Ok(delivery) if delivery.state.is_some_and(State::is_final) => self.forget(number),
            Ok(mut delivery) => {
                // Also when it was this program that reported `handed` and then did not come to give it: from that moment on the
                // agent can read the message by its number. That report can still be on its way, or have come after this answer.
                m.again |= delivery.again || m.telling.is_some() || m.told.is_some() || matches!(delivery.state, Some(State::Handed | State::WaitingOwner));
                delivery.again = m.again;
                (m.want, m.told, m.tell_at) = (Some(State::Handed), None, None);
                p.step = Step::Reporting(Box::new(delivery));
            }
            Err(Failure { code: Some(Code::NoSuchMessage), .. }) => self.forget(number),
            Err(_) => self.not_served(now, number),
        }
    }

    fn reported(&mut self, now: Now, number: u64, state: State, answer: Result<State, Failure>, out: &mut Vec<Do>) {
        let Some(m) = self.messages.get_mut(&number) else { return };
        m.telling = None;
        // The relay has an end of its own for this message, or never heard of it: no other answer will come.
        let for_good = matches!(&answer, Err(Failure { code: Some(Code::NoSuchMessage | Code::BadState | Code::BadRequest), .. }));
        if answer.is_ok() || for_good {
            m.told = Some(state);
        } else {
            m.tell_at = Some(now.at + PAUSE);
        }
        if !self.preparing.as_ref().is_some_and(|p| p.number == number && matches!(p.step, Step::Reporting(_))) || state != State::Handed {
            return;
        }
        if for_good {
            self.forget(number);
        } else if answer.is_err() {
            self.not_served(now, number);
        } else if let Some(Preparing { step: Step::Reporting(delivery), .. }) = self.preparing.take() {
            self.give(number, *delivery, out);
        }
    }

    /// Nothing goes on being prepared once something speaks against it.
    fn hold(&mut self, now: Now, facts: Facts<'_>) {
        if self.limit.as_ref().is_some_and(|l| now.at >= l.at || now.unix >= l.unix || (facts.account.is_some() && l.account.is_some() && facts.account != l.account.as_deref())) {
            self.limit = None;
        }
        if !self.may_hand_over(facts) {
            self.put_back();
        }
    }

    /// What follows from the whole, after every input.
    fn settle(&mut self, now: Now, facts: Facts<'_>, out: &mut Vec<Do>) {
        self.hold(now, facts);
        if matches!(&self.preparing, Some(Preparing { step: Step::Awake { until, .. }, .. }) if *until <= now.at) {
            self.put_back_for_a_while(now);
        }
        for (number, g) in self.given() {
            if g.until.is_none_or(|t| t > now.at) {
                continue;
            }
            if g.taken {
                self.end(now, number, State::Failed, out);
            } else if facts.ready && !facts.question && !facts.owner_waits {
                if let Some(g) = self.messages.get_mut(&number).and_then(Message::given) {
                    g.until = None;
                }
                self.cancel(number, out);
            }
        }
        if self.elsewhere {
            // It has them from the relay; each comes back here as a new one, should this chat receive again.
            self.messages.retain(|_, m| !matches!(m.stage, Stage::Waiting));
        }
        // What Claude is asked to give back goes first: it has the lower numbers.
        if self.preparing.is_none() && self.cancels.is_empty() && self.may_hand_over(facts) && self.pause.is_none_or(|t| t <= now.at) && self.given().len() < GIVEN_MAX {
            let waiting = self.messages.iter().filter(|(_, m)| matches!(m.stage, Stage::Waiting));
            if let Some(number) = waiting.min_by_key(|(n, m)| (m.failures / FAILURES, **n)).map(|(n, _)| *n) {
                let id = (self.fresh)();
                out.push(Do::Ask { id: id.clone() });
                self.preparing = Some(Preparing { number, step: Step::Awake { id, until: now.at + AWAKE } });
            }
        }
        for (number, m) in &mut self.messages {
            if let Some(g) = m.given() {
                let state = if facts.question && g.taken { State::WaitingOwner } else { State::Handed };
                m.want = Some(state);
            }
            let broken_off = facts.closing && m.want == Some(State::Failed);
            if m.telling.is_none() && m.want != m.told && m.tell_at.is_none_or(|t| t <= now.at) && !broken_off {
                m.telling = m.want;
                out.extend(m.want.map(|state| Do::Report { number: *number, state }));
            }
        }
        self.messages.retain(|_, m| !matches!(m.stage, Stage::Ended) || m.telling.is_some() || m.want != m.told);
        self.notes(facts, out);
        self.wake = self.times(now, facts).filter(|t| *t > now.at).min();
    }

    /// The lines for the owner about what waits.
    fn notes(&mut self, facts: Facts<'_>, out: &mut Vec<Do>) {
        let waiting: Vec<&Message> = self.messages.values().filter(|m| matches!(m.stage, Stage::Waiting)).collect();
        if self.stopped && !self.stop_shown && self.cancels.is_empty() && !waiting.is_empty() {
            self.stop_shown = true;
            let (what, they) = if waiting.len() == 1 { ("1 message waits".to_string(), "it comes") } else { (format!("{} messages wait", waiting.len()), "they come") };
            out.push(Do::Note(format!("ai-env: {what} since you pressed Stop; {they} after your next message")));
        }
        if !facts.lost {
            self.lost_shown.clear();
            return;
        }
        for m in waiting {
            if self.lost_shown.insert(m.from.clone()) {
                out.push(Do::Note(format!("ai-env: a message from {:?} waits: the VM of this chat is gone, and the chat moves to a new one with your next message", m.from)));
            }
        }
    }

    /// The times at which something is due.
    fn times<'a>(&'a self, now: Now, facts: Facts<'a>) -> impl Iterator<Item = Instant> + 'a {
        let awake = self.preparing.as_ref().and_then(|p| if let Step::Awake { until, .. } = p.step { Some(until) } else { None });
        let pause = self.pause.filter(|_| facts.ready);
        let limit = self.limit.as_ref().map(|l| l.at.min(now.at + LIMIT_LOOK));
        let each = self.messages.values().flat_map(|m| {
            let heard = if let Stage::Given(g) = &m.stage { g.until } else { None };
            [heard, m.tell_at.filter(|_| m.want != m.told)]
        });
        each.chain([awake, pause, limit]).flatten()
    }

    /// Whether a message may be prepared and given.
    fn may_hand_over(&self, facts: Facts<'_>) -> bool {
        facts.running && facts.ready && !facts.question && !self.stopped && !self.elsewhere && self.limit.is_none()
    }

    fn give(&mut self, number: u64, delivery: Delivery, out: &mut Vec<Do>) {
        let Some(m) = self.messages.get_mut(&number) else { return };
        let uuid = (self.fresh)();
        if !m.shown {
            m.shown = true;
            let files = match delivery.files.len() {
                0 => String::new(),
                1 => ", 1 file".to_string(),
                n => format!(", {n} files"),
            };
            out.push(Do::Note(format!("ai-env: message {number} from {:?} ({}{files})", m.from, human_bytes(delivery.text.len() as u64))));
        }
        let line = user_line(&uuid, &delivery);
        let again = user_line(&uuid, &Delivery { again: true, ..delivery });
        out.push(Do::Give { uuid: uuid.clone(), line, again });
        (m.again, m.failures, self.failed, self.hurried) = (true, 0, 0, false);
        m.stage = Stage::Given(Given { uuid, taken: false, over: false, pressed: false, stopped: false, until: None });
    }

    /// The messages that Claude has, as they are now.
    fn given(&self) -> Vec<(u64, Given)> {
        self.messages.iter().filter_map(|(n, m)| if let Stage::Given(g) = &m.stage { Some((*n, g.clone())) } else { None }).collect()
    }

    fn of_line(&mut self, uuid: &str) -> Option<(u64, &mut Given)> {
        self.messages.iter_mut().find_map(|(n, m)| m.given().filter(|g| g.uuid == uuid).map(|g| (*n, g)))
    }

    /// Claude is to take the line of `number` back, unless it was asked already. Nothing that is being prepared overtakes it.
    fn cancel(&mut self, number: u64, out: &mut Vec<Do>) {
        self.put_back();
        let Some(g) = self.messages.get_mut(&number).and_then(Message::given) else { return };
        if !self.cancels.values().any(|uuid| *uuid == g.uuid) {
            let id = (self.fresh)();
            self.cancels.insert(id.clone(), g.uuid.clone());
            out.push(Do::Cancel { id, uuid: g.uuid.clone() });
        }
    }

    /// The owner ended it and no Claude has it any more: if the work had begun, it has failed; else the message waits.
    fn stop(&mut self, now: Now, number: u64, out: &mut Vec<Do>) {
        if self.messages.get_mut(&number).is_some_and(|m| m.begun || m.given().is_some_and(|g| g.taken)) {
            self.end(now, number, State::Failed, out);
        } else {
            self.back(number, out);
        }
    }

    /// Claude took the line of `number` out of its queue. After a move it can hold work that had begun before: when the owner
    /// ended that, it does not begin again. For a "Send now" it only makes room.
    fn given_back(&mut self, now: Now, number: u64, out: &mut Vec<Do>) {
        if self.messages.get_mut(&number).and_then(Message::given).is_some_and(|g| g.over) {
            self.stop(now, number, out);
        } else {
            self.back(number, out);
        }
    }

    /// The message of a line that Claude has waits again.
    fn back(&mut self, number: u64, out: &mut Vec<Do>) {
        let Some(m) = self.messages.get_mut(&number) else { return };
        out.extend(m.given().map(|g| Do::Retire { uuid: g.uuid.clone() }));
        (m.stage, m.want) = (Stage::Waiting, None);
        if m.withdrawn {
            self.forget(number);
        }
    }

    fn end(&mut self, now: Now, number: u64, state: State, out: &mut Vec<Do>) {
        let Some(m) = self.messages.get_mut(&number) else { return };
        let Some(g) = m.given().cloned() else { return };
        out.push(Do::Retire { uuid: g.uuid });
        let tell_at = (g.stopped && state == State::Failed).then(|| now.at + CLOSES);
        (m.stage, m.want, m.tell_at) = (Stage::Ended, Some(state), tell_at);
    }

    /// Nothing is prepared any more: its message waits.
    fn put_back(&mut self) {
        if let Some(m) = self.preparing.take().and_then(|p| self.messages.get_mut(&p.number)) {
            m.want = None;
        }
    }

    fn put_back_for_a_while(&mut self, now: Now) {
        self.put_back();
        self.pause = Some(now.at + PAUSE * (1 << self.failed.min(DOUBLED_MAX)));
        self.failed += 1;
    }

    /// The relay did not serve the message that is being prepared.
    fn not_served(&mut self, now: Now, number: u64) {
        self.put_back_for_a_while(now);
        if let Some(m) = self.messages.get_mut(&number) {
            m.failures = m.failures.saturating_add(1);
        }
    }

    /// The message is at its end elsewhere.
    fn forget(&mut self, number: u64) {
        self.preparing.take_if(|p| p.number == number);
        self.messages.remove(&number);
    }
}

impl Message {
    fn new(from: String, again: bool) -> Message {
        Message {
            from,
            stage: Stage::Waiting,
            again,
            begun: false,
            shown: false,
            withdrawn: false,
            limits: 0,
            failures: 0,
            want: None,
            told: None,
            telling: None,
            tell_at: None,
        }
    }

    fn given(&mut self) -> Option<&mut Given> {
        if let Stage::Given(g) = &mut self.stage { Some(g) } else { None }
    }
}

/// The line that gives Claude a message: marked as nobody's typing, so that it is never a command, and with no `origin`.
fn user_line(uuid: &str, delivery: &Delivery) -> Bytes {
    let (uuid, text) = (serde_json::json!(uuid), serde_json::json!(envelope::of(delivery)));
    Bytes::from(format!(
        r#"{{"type":"user","uuid":{uuid},"session_id":"","parent_tool_use_id":null,"isSynthetic":true,"client_composed":true,"message":{{"role":"user","content":[{{"type":"text","text":{text}}}]}}}}"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::claude::classify_child;
    use ai_env_messenger::wire::{FileInfo, Kind};

    pub(super) fn delivery(number: u64, state: State) -> Delivery {
        Delivery { number, from: "lead".into(), to: vec![], kind: Kind::Text, text: format!("text {number}"), reply_to: None, files: vec![], stored_at: 1_798_000_000, state: Some(state), again: state != State::Stored }
    }

    fn busy() -> Failure {
        Failure::of(Code::Busy, "too many requests")
    }

    /// Uuids and request ids in the order they are made: `x1`, `x2` and so on.
    pub(super) fn counted() -> Box<dyn FnMut() -> String> {
        let mut n = 0;
        Box::new(move || {
            n += 1;
            format!("x{n}")
        })
    }

    const READY: Facts<'static> = Facts { running: true, ready: true, question: false, lost: false, owner_waits: false, closing: false, account: Some("a") };

    struct Rig {
        h: HandOver,
        now: Now,
        facts: Facts<'static>,
    }

    fn rig() -> Rig {
        Rig { h: HandOver::new(counted()), now: Now { at: Instant::now(), unix: 1_798_000_000 }, facts: READY }
    }

    /// What was asked for, in a few words.
    fn words(all: &[Do]) -> Vec<String> {
        let word = |d: &Do| match d {
            Do::Ask { id } => format!("ask {id}"),
            Do::Fetch { number } => format!("fetch {number}"),
            Do::Report { number, state } => format!("report {number} {}", serde_json::to_value(state).unwrap().as_str().unwrap()),
            Do::Give { uuid, line, .. } => format!("give {uuid}{}", if String::from_utf8_lossy(line).contains("handed over before") { " again" } else { "" }),
            Do::Cancel { id, uuid } => format!("cancel {id} {uuid}"),
            Do::Retire { uuid } => format!("retire {uuid}"),
            Do::Note(text) => text.clone(),
        };
        all.iter().map(word).collect()
    }

    impl Rig {
        fn on(&mut self, input: Input) -> Vec<String> {
            let all = self.h.on(self.now, self.facts, input);
            words(&all)
        }

        fn head(&mut self, number: u64) -> Vec<String> {
            self.on(Input::Head { number, from: "lead".into(), again: false })
        }

        fn answer(&mut self, id: &str, cancelled: bool) -> Vec<String> {
            self.on(Input::Heard(Heard::Answer { id: id.into(), cancelled }))
        }

        fn fetched(&mut self, number: u64) -> Vec<String> {
            self.on(Input::Fetched { number, answer: Ok(delivery(number, State::Stored)) })
        }

        fn reported(&mut self, number: u64, state: State) -> Vec<String> {
            self.on(Input::Reported { number, state, answer: Ok(state) })
        }

        fn life(&mut self, uuid: &str, state: Life) -> Vec<String> {
            self.on(Input::Heard(Heard::Life { uuid: uuid.into(), state }))
        }

        fn result(&mut self, uuids: &[&str], ok: bool) -> Vec<String> {
            self.on(Input::Heard(Heard::Result { uuids: uuids.iter().map(ToString::to_string).collect(), ok, limit: None }))
        }

        fn limit(&mut self, resets_at: Option<u64>) -> Vec<String> {
            let hit = LimitHit { text: "You've hit your weekly limit".into(), kind: Some("seven_day".into()), resets_at, http: Some(429), info: None };
            self.on(Input::Heard(Heard::Result { uuids: vec![], ok: false, limit: Some(hit) }))
        }

        fn later(&mut self, s: u64) -> Vec<String> {
            self.now = Now { at: self.now.at + Duration::from_secs(s), unix: self.now.unix + s };
            self.on(Input::Look)
        }

        /// Gives the message that is being asked about, whose `Ask` is `asked`; its uuid.
        fn give(&mut self, number: u64, asked: &[String]) -> String {
            let id = asked.iter().find_map(|w| w.strip_prefix("ask ")).expect("an ask").to_string();
            assert_eq!(self.answer(&id, false), [format!("fetch {number}")]);
            assert_eq!(self.fetched(number), [format!("report {number} handed")]);
            let gave = self.reported(number, State::Handed);
            gave.iter().find_map(|w| w.strip_prefix("give ")).expect("given").split(' ').next().unwrap().to_string()
        }

        /// A new message given at once.
        fn given(&mut self, number: u64) -> String {
            let asked = self.head(number);
            self.give(number, &asked)
        }

        fn open(&self) -> usize {
            self.h.messages.len()
        }
    }

    #[test]
    fn when_another_program_has_the_name_only_what_claude_has_goes_on() {
        let mut r = rig();
        let (taken, untaken) = (r.given(1), r.given(2));
        r.life(&taken, Life::Started);
        let asked = r.head(3);
        r.head(4);
        let id = asked[0].strip_prefix("ask ").unwrap().to_string();
        assert_eq!(r.answer(&id, false), ["fetch 3"]);
        assert_eq!(r.on(Input::Elsewhere), [""; 0]);
        assert_eq!((r.fetched(3), r.later(4_000)), (vec![], vec![]), "3 and 4 are the other program's");
        assert_eq!(r.result(&[&taken], true), [format!("retire {taken}"), "report 1 confirmed".into()]);
        r.reported(1, State::Confirmed);
        // Stop puts a message back, and what is put back is the other's too.
        let cancel = r.on(Input::Stop);
        let id = cancel[0].strip_prefix("cancel ").unwrap().split(' ').next().unwrap().to_string();
        assert_eq!(r.answer(&id, true), [format!("retire {untaken}")]);
        assert_eq!(r.on(Input::OwnerWrote), [""; 0]);
        // The owner writes the name line again.
        assert_eq!(r.on(Input::Connected), [""; 0]);
        let asked = r.on(Input::Head { number: 2, from: "lead".into(), again: true });
        let id = asked[0].strip_prefix("ask ").unwrap().to_string();
        r.answer(&id, false);
        r.on(Input::Fetched { number: 2, answer: Ok(delivery(2, State::Handed)) });
        assert!(r.reported(2, State::Handed).iter().any(|w| w.starts_with("give ") && w.ends_with(" again")));
    }

    #[test]
    fn one_message_at_a_time_is_prepared_in_the_order_of_the_numbers_and_given_when_the_relay_has_handed() {
        let mut r = rig();
        assert_eq!(r.head(17), ["ask x1"], "awake first");
        assert_eq!(r.head(9), [""; 0], "one at a time");
        assert_eq!(r.head(12), [""; 0]);
        assert_eq!(r.answer("someone-elses", false), [""; 0]);
        assert_eq!(r.answer("x1", false), ["fetch 17"]);
        assert_eq!(r.fetched(17), ["report 17 handed"], "reported first");
        assert_eq!(r.reported(17, State::Handed), [r#"ai-env: message 17 from "lead" (7 B)"#, "give x2", "ask x3"]);
        assert_eq!(r.answer("x3", false), ["fetch 9"], "then the lowest number");
        // Nothing of a lost race: an answer twice, a text nobody waits for, a report of a message that is unknown.
        assert_eq!(r.answer("x3", false), [""; 0]);
        assert_eq!(r.fetched(12), [""; 0]);
        assert_eq!(r.reported(99, State::Handed), [""; 0]);
    }

    #[test]
    fn at_most_eight_are_with_claude_and_the_ninth_comes_when_one_ends() {
        let mut r = rig();
        let mut asked = r.head(1);
        for n in 2..=12 {
            assert_eq!(r.head(n), [""; 0]);
        }
        let mut uuids = Vec::new();
        for n in 1..=8 {
            let id = asked.iter().find_map(|w| w.strip_prefix("ask ")).unwrap().to_string();
            r.answer(&id, false);
            r.fetched(n);
            asked = r.reported(n, State::Handed);
            uuids.push(asked.iter().find_map(|w| w.strip_prefix("give ")).unwrap().to_string());
        }
        assert!(!asked.iter().any(|w| w.starts_with("ask")), "eight are open: {asked:?}");
        r.life(&uuids[2], Life::Started);
        let ended = r.result(&[], true);
        assert_eq!(ended[0], format!("retire {}", uuids[2]));
        assert!(ended[1].starts_with("ask") && ended[2] == "report 3 confirmed", "{ended:?}");
    }

    /// Rule 2, before the preparation and at each of its steps: whatever speaks against it, nothing is given.
    #[test]
    fn nothing_is_given_while_anything_speaks_against_it() {
        type Change = fn(&mut Rig);
        let against: [(&str, Change, Change); 7] = [
            ("no Claude runs", |r| r.facts.running = false, |r| r.facts.running = true),
            ("a move, a held line, a dead link", |r| r.facts.ready = false, |r| r.facts.ready = true),
            ("a question is open", |r| r.facts.question = true, |r| r.facts.question = false),
            ("the owner pressed Stop", |r| drop(r.on(Input::Stop)), |r| drop(r.h.on(r.now, r.facts, Input::OwnerWrote))),
            ("the account is at its limit", |r| drop(r.limit(None)), |r| drop(r.h.on(r.now, r.facts, Input::Heard(Heard::Result { uuids: vec![], ok: true, limit: None })))),
            ("the process ended", |r| { r.facts.running = false; drop(r.on(Input::Ended)) }, |r| r.facts.running = true),
            ("the relay took it back", |r| drop(r.on(Input::Withdrawn { number: 5 })), |r| drop(r.h.on(r.now, r.facts, Input::Head { number: 5, from: "lead".into(), again: false }))),
        ];
        for (what, set, unset) in against {
            for step in 0..4 {
                let mut r = rig();
                let done = |all: &[String]| all.iter().any(|w| w.starts_with("give") || w.starts_with("ask") || w.starts_with("fetch"));
                if step == 0 {
                    set(&mut r);
                    if what == "the relay took it back" {
                        continue;
                    }
                }
                let asked = r.head(5);
                assert_eq!(done(&asked), step > 0, "{what}, {step}: {asked:?}");
                if step > 1 {
                    r.answer("x1", false);
                }
                if step > 2 {
                    r.fetched(5);
                }
                if step > 0 {
                    set(&mut r);
                }
                // The answers that were on their way still come.
                for all in [r.answer("x1", false), r.fetched(5), r.reported(5, State::Handed), r.on(Input::Look)] {
                    assert!(!done(&all), "{what}, {step}: {all:?}");
                }
                assert!(r.h.given().is_empty(), "{what}, {step}");
                // And when nothing speaks against it any more, it begins again from the start.
                unset(&mut r);
                r.on(Input::Look);
                assert!(matches!(&r.h.preparing, Some(Preparing { number: 5, step: Step::Awake { .. } })), "{what}, {step}: {:?}", r.h.preparing);
            }
        }
    }

    #[test]
    fn the_line_is_marked_as_nobodys_typing_and_the_one_for_a_move_says_again() {
        let mut h = HandOver::new(counted());
        let now = Now { at: Instant::now(), unix: 0 };
        h.on(now, READY, Input::Head { number: 17, from: "lead".into(), again: false });
        h.on(now, READY, Input::Heard(Heard::Answer { id: "x1".into(), cancelled: false }));
        let files = vec![FileInfo { index: 1, name: "a.md".into(), size: 3, sha256: "0".repeat(64) }];
        h.on(now, READY, Input::Fetched { number: 17, answer: Ok(Delivery { files, text: "/clear \"x\"".into(), ..delivery(17, State::Stored) }) });
        let all = h.on(now, READY, Input::Reported { number: 17, state: State::Handed, answer: Ok(State::Handed) });
        let [Do::Note(note), Do::Give { uuid, line, again }] = &all[..] else { panic!("{all:?}") };
        assert_eq!(note, r#"ai-env: message 17 from "lead" (10 B, 1 file)"#);
        let (line, again) = (std::str::from_utf8(line).unwrap(), std::str::from_utf8(again).unwrap());
        let start = format!(r#"{{"type":"user","uuid":"{uuid}","session_id":"","parent_tool_use_id":null,"isSynthetic":true,"client_composed":true,"message":{{"role":"user","content":[{{"type":"text","text":""#);
        assert!(line.starts_with(&start) && again.starts_with(&start), "{line}");
        let envelope = |line: &str| {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(v.get("origin").is_none());
            serde_json::from_str::<serde_json::Value>(v["message"]["content"][0]["text"].as_str().unwrap()).unwrap()
        };
        let (first, second) = (envelope(line), envelope(again));
        assert_eq!((&first["message_from_agent"], &first["number"], &first["text"]), (&"lead".into(), &17.into(), &"/clear \"x\"".into()));
        assert!(!first["note"].as_str().unwrap().contains("handed over before") && second["note"].as_str().unwrap().contains("handed over before"));
        assert_eq!(first["text"], second["text"]);
    }

    #[test]
    fn a_message_is_taken_when_it_started_or_a_result_names_it_and_by_nothing_else() {
        for (what, proof, named) in [("started", true, false), ("named", false, true), ("neither", false, false)] {
            let mut r = rig();
            let u = r.given(5);
            r.life(&u, Life::Queued);
            r.life(&u, Life::Completed);
            if proof {
                assert_eq!(r.life(&u, Life::Started), [""; 0]);
                assert_eq!(r.life(&u, Life::Completed), [""; 0], "the turn goes on");
            }
            let ended = if named { r.result(&["o1", &u], true) } else { r.result(&["o1"], true) };
            assert_eq!(ended, if proof || named { vec![format!("retire {u}"), "report 5 confirmed".into()] } else { vec![] }, "{what}");
        }
    }

    /// Two in one turn, one that waits for the next, and one whose turn went wrong.
    #[test]
    fn the_next_result_after_the_taking_is_the_end_of_all_that_were_taken() {
        let mut r = rig();
        let (a, b, c) = (r.given(1), r.given(2), r.given(3));
        r.life(&a, Life::Started);
        r.life(&b, Life::Started);
        assert_eq!(r.result(&["o1"], true), [format!("retire {a}"), format!("retire {b}"), "report 1 confirmed".into(), "report 2 confirmed".into()]);
        r.life(&c, Life::Started);
        assert_eq!(r.result(&[&c], false), [format!("retire {c}"), "report 3 failed".into()]);
        for (n, state) in [(1, State::Confirmed), (2, State::Confirmed), (3, State::Failed)] {
            r.reported(n, state);
        }
        assert_eq!(r.open(), 0);
        // What comes too late changes nothing.
        assert_eq!(r.life(&c, Life::Cancelled), [""; 0]);
        assert_eq!(r.result(&[&a, &b, &c], true), [""; 0]);
    }

    #[test]
    fn the_accounts_limit_puts_a_message_back_until_it_is_over_and_three_times_at_most() {
        let mut r = rig();
        let mut u = r.given(5);
        r.head(6);
        for round in 1..=3u64 {
            r.life(&u, Life::Started);
            let ends = r.now.unix + 1_000;
            assert_eq!(r.limit(Some(ends)), [format!("retire {u}")], "round {round}");
            assert_eq!(r.later(999), [""; 0]);
            let asked = r.later(1);
            u = r.give(5, &asked);
            let Stage::Given(_) = &r.h.messages[&5].stage else { panic!() };
            // Message 6 is prepared behind it; it plays no part here.
            r.on(Input::Withdrawn { number: 6 });
            r.head(6);
        }
        r.life(&u, Life::Started);
        assert_eq!(r.limit(None), [format!("retire {u}"), "report 5 failed".into()], "the fourth time");

        // Another account ends it at once, a good turn too, and so does the wall clock after the Mac slept.
        for how in 0..3 {
            let mut r = rig();
            let u = r.given(5);
            r.life(&u, Life::Started);
            r.limit(Some(r.now.unix + 5_000));
            assert_eq!(r.on(Input::Look), [""; 0]);
            assert_eq!(r.h.wake_at(), Some(r.now.at + LIMIT_LOOK), "the timers stand still while the Mac sleeps");
            let asked = match how {
                0 => {
                    r.facts.account = Some("b");
                    r.on(Input::Look)
                }
                1 => r.result(&["o1"], true),
                _ => {
                    r.now.unix += 5_000;
                    r.on(Input::Look)
                }
            };
            assert!(asked[0].starts_with("ask"), "{how}: {asked:?}");
        }
        // The event before the result lends it the time; a time in the past, or none, is no reason to try at once.
        for (event, resets_at, least) in [(true, None, 7_200), (false, Some(5), 60), (false, None, 3_600)] {
            let mut r = rig();
            let u = r.given(5);
            r.life(&u, Life::Started);
            if event {
                r.on(Input::Heard(Heard::Refused(RateLimitInfo { status: Some("rejected"), resets_at: Some(r.now.unix + 7_200), rate_limit_type: Some("seven_day".into()), ..RateLimitInfo::default() })));
            }
            r.limit(resets_at);
            assert_eq!(r.later(least - 1), [""; 0]);
            assert!(r.later(1)[0].starts_with("ask"));
        }
    }

    #[test]
    fn stop_takes_back_what_waits_and_nothing_is_given_until_the_owner_writes() {
        let mut r = rig();
        let (a, b, c) = (r.given(1), r.given(2), r.given(3));
        r.life(&a, Life::Started);
        assert_eq!(r.on(Input::Stop), [format!("cancel x7 {b}"), format!("cancel x8 {c}")], "before the interrupt, and not the one that was taken");
        assert_eq!(r.on(Input::Stop), [""; 0], "a second press asks nothing twice");
        assert_eq!(r.life(&b, Life::Cancelled), [format!("retire {b}")]);
        assert_eq!(r.answer("x7", true), [""; 0]);
        // Claude was quicker with the third one: the interrupt ends its turn.
        assert_eq!(r.life(&c, Life::Started), ["ai-env: 1 message waits since you pressed Stop; it comes after your next message"]);
        assert_eq!(r.answer("x8", false), [""; 0]);
        assert_eq!(r.result(&[&a], false), [format!("retire {a}"), format!("retire {c}")]);
        assert_eq!(r.on(Input::Connected), [""; 0]);
        assert_eq!(r.later(1), [""; 0], "the chat may be closing");
        assert_eq!(r.later(1), ["report 1 failed", "report 3 failed"]);
        for all in [r.head(4), r.later(1_000), r.on(Input::Connected)] {
            assert!(all.iter().all(|w| w.starts_with("report")), "{all:?}");
        }
        let asked = r.on(Input::OwnerWrote);
        assert!(asked[0].starts_with("ask"));
        let again = r.give(2, &asked);
        assert!(again != b, "a uuid is used once");
    }

    /// Claude is gone while the relay is being told `handed`. Whichever answer comes first, that report or the text as it was
    /// stored before it: the next Claude could have read the message by its number, so it hears that this is not the first time.
    #[test]
    fn a_report_that_is_still_on_its_way_counts_as_handed_over() {
        for report_first in [true, false] {
            let mut r = rig();
            let ask = |all: Vec<String>| all.iter().find_map(|w| w.strip_prefix("ask ")).unwrap().to_string();
            let asked = ask(r.head(1));
            assert_eq!(r.answer(&asked, false), ["fetch 1"]);
            assert_eq!(r.fetched(1), ["report 1 handed"]);
            let asked = ask(r.on(Input::Ended));
            assert_eq!(r.answer(&asked, false), ["fetch 1"]);
            if report_first {
                assert_eq!(r.reported(1, State::Handed), [""; 0], "it is the old one's");
                assert_eq!(r.fetched(1), ["report 1 handed"]);
            } else {
                assert_eq!(r.fetched(1), [""; 0], "one report at a time");
            }
            let gave = r.reported(1, State::Handed);
            assert!(gave.iter().any(|w| w.starts_with("give ") && w.ends_with(" again")), "the report first: {report_first}: {gave:?}");
        }
    }

    #[test]
    fn send_now_takes_back_what_waits_and_gives_it_again() {
        let mut r = rig();
        let (a, b, c) = (r.given(1), r.given(2), r.given(3));
        r.life(&a, Life::Started);
        r.on(Input::OwnerWrote);
        assert_eq!(r.on(Input::SendNow), [format!("cancel x7 {b}"), format!("cancel x8 {c}")], "before the interrupt, and not the one that was taken");
        assert_eq!(r.on(Input::SendNow), [""; 0], "a second press asks nothing twice");
        assert_eq!(r.head(4), [""; 0], "a new one does not overtake them");
        assert_eq!(r.life(&b, Life::Cancelled), [format!("retire {b}")]);
        assert_eq!(r.answer("x7", true), [""; 0]);
        // Claude was quicker with the third one: the interrupt ends its turn.
        let asked = r.life(&c, Life::Started);
        assert_eq!(asked, ["ask x9"], "no Stop: it comes again without a line of the owner's");
        assert_eq!(r.answer("x8", false), [""; 0]);
        for _ in 0..2 {
            r.on(Input::Heard(Heard::SentNow { ended: true }));
        }
        assert_eq!(r.result(&[&a], false), [format!("retire {a}"), format!("retire {c}"), "report 1 failed".into(), "report 3 failed".into()], "no Stop: nothing waits for a close");
        assert!(r.give(2, &asked) != b, "a uuid is used once");
        // The VM is lost before Claude has ended the turn, or in the middle of the answers: nothing lies before the owner's line
        // in the new one. The running one has failed, the other waits.
        for answered in [false, true] {
            let mut r = rig();
            let (a, b) = (r.given(1), r.given(2));
            r.life(&a, Life::Started);
            r.on(Input::SendNow);
            if answered {
                assert_eq!(r.life(&b, Life::Cancelled)[0], format!("retire {b}"));
            }
            r.facts.running = false;
            r.facts.ready = false;
            let gone = r.on(Input::Ended);
            assert!(gone.contains(&format!("retire {a}")) && gone.contains(&"report 1 failed".into()), "{gone:?}");
            assert_eq!(gone.contains(&format!("retire {b}")), !answered);
            assert!(r.h.given().is_empty() && r.h.messages.contains_key(&2));
        }
        // What is being prepared does not overtake what is asked back.
        let mut r = rig();
        let (a, b) = (r.given(1), r.given(2));
        r.life(&a, Life::Started);
        assert_eq!(r.head(3), ["ask x5"]);
        assert_eq!(r.on(Input::SendNow), [format!("cancel x6 {b}")]);
        assert_eq!(r.answer("x5", false), [""; 0]);
        let next = r.answer("x6", true);
        assert!(r.give(2, &next[1..]) != b);
        // After a move a line holds work that had begun, and the new Claude has not taken it: it makes room like the others,
        // whether Claude gives it back, is gone before that, or was not there when the owner pressed.
        for how in ["given back", "gone", "not there"] {
            let mut r = rig();
            let a = r.given(1);
            r.life(&a, Life::Started);
            r.on(Input::Ended);
            r.facts.running = how != "not there";
            let pressed = r.on(Input::SendNow);
            let retired = match how {
                "given back" => r.life(&a, Life::Cancelled),
                "gone" => r.on(Input::Ended),
                _ => pressed,
            };
            assert_eq!(retired[0], format!("retire {a}"), "{how}");
            assert!(r.h.begun() && r.h.given().is_empty() && !retired.iter().any(|w| w.starts_with("report")), "{how}: {retired:?}");
        }
        // No Claude runs: there is nobody to ask, and what waits is only taken off the list.
        let mut r = rig();
        let u = r.given(1);
        (r.facts.running, r.facts.ready) = (false, false);
        assert_eq!(r.on(Input::SendNow), [format!("retire {u}")]);
        assert!(!r.h.stopped && r.h.messages.contains_key(&1));
    }

    #[test]
    fn a_send_now_that_ended_no_turn_ends_no_message() {
        // Claude takes the owner's line into the turn, or had taken it before: the message works on, and a lost VM takes it along.
        let answer = |word: &str| {
            let said = serde_json::json!({"type": "control_response", "response": {"subtype": "success", "request_id": "now", "response": {"send_now": word, "still_queued": []}}}).to_string();
            heard(&classify_child(said.as_bytes()), said.as_bytes()).unwrap()
        };
        for word in ["delivering", "nothing_waiting"] {
            let said = answer(word);
            let mut r = rig();
            let a = r.given(1);
            r.life(&a, Life::Started);
            r.on(Input::SendNow);
            r.on(Input::SendNow);
            r.on(Input::Heard(said.clone()));
            assert!(r.h.given()[0].1.pressed, "the second one has no answer yet");
            r.on(Input::Heard(said.clone()));
            assert_eq!(r.on(Input::Ended), [""; 0]);
            assert_eq!(r.h.given()[0].1.uuid, a);
            // The turn that it did end is over also when a later press ended none; and so is what a Stop ended.
            for first in [Input::SendNow, Input::Stop] {
                let mut r = rig();
                let a = r.given(1);
                r.life(&a, Life::Started);
                r.on(first);
                r.on(Input::Heard(answer("stopped")));
                r.on(Input::SendNow);
                r.on(Input::Heard(said.clone()));
                assert_eq!(r.on(Input::Ended)[0], format!("retire {a}"));
            }
            // A process that is gone answers no more: the next one's first answer is for the press that it got.
            let mut r = rig();
            let a = r.given(1);
            r.life(&a, Life::Started);
            r.on(Input::SendNow);
            assert_eq!(r.on(Input::Ended)[0], format!("retire {a}"));
            let b = r.given(2);
            r.life(&b, Life::Started);
            r.on(Input::SendNow);
            r.on(Input::Heard(said));
            assert_eq!(r.on(Input::Ended), [""; 0]);
            assert_eq!(r.h.given()[0].1.uuid, b);
        }
    }

    #[test]
    fn work_that_a_lost_process_began_is_known_until_its_end() {
        let mut r = rig();
        let a = r.given(1);
        r.life(&a, Life::Started);
        assert!(!r.h.begun());
        r.on(Input::Ended);
        assert!(r.h.begun());
        r.on(Input::Ended);
        assert!(r.h.begun(), "also when the next process is lost before it takes the line");
        // The account's limit puts it back: it comes again, and what it sent before is still known.
        r.life(&a, Life::Started);
        r.limit(None);
        assert!(r.h.given().is_empty() && r.h.begun());
        let next = r.later(3_601);
        let b = r.give(1, &next);
        assert!(r.h.begun());
        r.life(&b, Life::Started);
        r.result(&[&b], true);
        assert!(!r.h.begun());
    }

    #[test]
    fn a_cancel_that_came_too_late_leaves_the_message_with_claude() {
        // `cancelled:false` with no frame before it: it was taken all the same, and the interrupt's result ends it.
        let mut r = rig();
        let u = r.given(1);
        r.on(Input::Stop);
        assert_eq!(r.answer("x3", false), [""; 0]);
        assert_eq!(r.result(&["o1"], false), [format!("retire {u}")]);
        assert_eq!(r.later(2), ["report 1 failed"]);
        // The answer after the end, and Stop when nothing of ours runs: then the note comes with the first that waits.
        let mut r = rig();
        let u = r.given(1);
        r.on(Input::Stop);
        r.life(&u, Life::Started);
        r.result(&[&u], true);
        assert_eq!(r.answer("x3", false), [""; 0]);
        assert_eq!(r.head(2), ["ai-env: 1 message waits since you pressed Stop; it comes after your next message"]);
        assert_eq!(r.head(3), [""; 0], "once");
    }

    #[test]
    fn a_question_during_the_work_is_reported_and_so_is_its_answer() {
        let mut r = rig();
        let (a, b) = (r.given(1), r.given(2));
        r.life(&a, Life::Started);
        r.facts.question = true;
        assert_eq!(r.on(Input::Look), ["report 1 waiting_owner"], "only what is in work");
        assert_eq!(r.on(Input::Look), [""; 0]);
        // Answered before the relay took the first: the newest state follows.
        r.facts.question = false;
        assert_eq!(r.on(Input::Look), [""; 0], "one report at a time");
        assert_eq!(r.reported(1, State::WaitingOwner), ["report 1 handed"]);
        assert_eq!(r.reported(1, State::Handed), [""; 0]);
        // A move while it is open: the question is gone with its process.
        r.facts.question = true;
        r.on(Input::Look);
        r.reported(1, State::WaitingOwner);
        (r.facts.question, r.facts.running, r.facts.ready) = (false, false, false);
        assert_eq!(r.on(Input::Ended), ["report 1 handed"]);
        (r.facts.running, r.facts.ready) = (true, true);
        r.life(&a, Life::Started);
        r.life(&b, Life::Started);
        assert_eq!(r.result(&[&a], true), [format!("retire {a}"), format!("retire {b}"), "report 2 confirmed".into()], "after the one on its way");
        assert_eq!(r.reported(1, State::Handed), ["report 1 confirmed"]);
    }

    #[test]
    fn a_lost_vm_leaves_the_open_lines_for_the_move_and_a_waiting_message_never_starts_one() {
        let mut r = rig();
        let (a, b) = (r.given(1), r.given(2));
        r.life(&a, Life::Started);
        (r.facts.running, r.facts.ready) = (false, false);
        assert_eq!(r.on(Input::Ended), [""; 0], "both stay on the list");
        assert_eq!(r.life(&a, Life::Queued), [""; 0]);
        (r.facts.running, r.facts.ready) = (true, true);
        r.on(Input::Look);
        // A result before it is taken again is not its end: it belongs to a line before it.
        assert_eq!(r.result(&["o1"], true), [""; 0]);
        r.life(&a, Life::Started);
        assert_eq!(r.result(&[&a], true), [format!("retire {a}"), "report 1 confirmed".into()]);
        // Taken back it waits, and says when it comes again that it was handed over before.
        assert_eq!(r.life(&b, Life::Cancelled), [format!("retire {b}"), "ask x5".into()]);
        r.answer("x5", false);
        r.fetched(2);
        assert_eq!(r.reported(2, State::Handed), ["give x6 again"], "and no second line in Cursor");

        // Nothing is open and messages wait: one line for each sender, for each loss.
        let mut r = rig();
        (r.facts.running, r.facts.ready, r.facts.lost) = (false, false, true);
        assert_eq!(r.head(1), [r#"ai-env: a message from "lead" waits: the VM of this chat is gone, and the chat moves to a new one with your next message"#]);
        assert_eq!(r.head(2), [""; 0]);
        assert_eq!(r.on(Input::Head { number: 3, from: "web".into(), again: false }).len(), 1);
        assert_eq!(r.on(Input::Look), [""; 0]);
        (r.facts.running, r.facts.ready, r.facts.lost) = (true, true, false);
        assert_eq!(r.on(Input::OwnerWrote), ["ask x1"]);
        (r.facts.running, r.facts.ready, r.facts.lost) = (false, false, true);
        assert_eq!(r.on(Input::Ended).len(), 2);
    }

    #[test]
    fn what_the_owner_stopped_starts_no_move_and_is_not_begun_again() {
        for order in ["stop, then the end", "the end, then stop"] {
            let mut r = rig();
            let (a, b) = (r.given(1), r.given(2));
            r.life(&a, Life::Started);
            let all = if order == "stop, then the end" {
                r.on(Input::Stop);
                r.facts.running = false;
                r.on(Input::Ended)
            } else {
                r.facts.running = false;
                r.on(Input::Ended);
                r.on(Input::Stop)
            };
            assert_eq!(all, [format!("retire {a}"), format!("retire {b}"), "ai-env: 1 message waits since you pressed Stop; it comes after your next message".into()], "{order}");
            assert_eq!(r.later(2), ["report 1 failed"], "{order}");
        }
        // The new VM's Claude has both in its queue and gives them back, and says so in one way or the other.
        for by_answer in [true, false] {
            let mut r = rig();
            let (a, b) = (r.given(1), r.given(2));
            r.life(&a, Life::Started);
            r.facts.running = false;
            r.on(Input::Ended);
            (r.facts.running, r.facts.ready) = (true, false);
            assert_eq!(r.on(Input::Stop), [format!("cancel x5 {a}"), format!("cancel x6 {b}")]);
            let all = [("x5", &a), ("x6", &b)].map(|(id, uuid)| if by_answer { r.answer(id, true) } else { r.life(uuid, Life::Cancelled) }.remove(0));
            assert_eq!(all, [format!("retire {a}"), format!("retire {b}")], "{by_answer}");
            assert_eq!(r.later(2), ["report 1 failed"], "{by_answer}");
            r.reported(1, State::Failed);
            r.facts.ready = true;
            let asked = r.on(Input::OwnerWrote);
            r.give(2, &asked);
            assert_eq!(r.open(), 1, "{by_answer}: the first one is not begun again");
        }
    }

    /// Cursor presses Stop by itself when the chat's tab is closed, and the chat's end comes right behind it. The message that
    /// Claude had stays `handed`: whoever opens the chat again gets it again.
    #[test]
    fn a_chat_that_is_closed_reports_no_failure() {
        for (end, first) in [("the turn", true), ("the turn", false), ("the process", true), ("the process", false)] {
            let mut r = rig();
            let (a, _) = (r.given(1), r.given(2));
            r.life(&a, Life::Started);
            r.on(Input::Stop);
            let mut all = Vec::new();
            for close in [!first, first] {
                if close {
                    (r.facts.closing, r.facts.ready) = (true, false);
                    all.extend(r.on(Input::Look));
                } else if end == "the turn" {
                    all.extend(r.result(&[&a], false));
                } else {
                    r.facts.running = false;
                    all.extend(r.on(Input::Ended));
                }
                all.extend(r.later(1));
            }
            all.extend(r.later(600));
            all.extend(r.on(Input::Connected));
            assert!(all.contains(&format!("retire {a}")) && !all.iter().any(|w| w.starts_with("report")), "{end}, {first}: {all:?}");
        }
        // Work that was done is told all the same.
        let mut r = rig();
        let a = r.given(1);
        r.life(&a, Life::Started);
        (r.facts.closing, r.facts.ready) = (true, false);
        assert_eq!(r.result(&[&a], true), [format!("retire {a}"), "report 1 confirmed".into()]);
    }

    #[test]
    fn a_message_that_was_reported_and_then_not_given_comes_with_the_word_again() {
        let mut r = rig();
        r.head(1);
        r.answer("x1", false);
        r.fetched(1);
        r.facts.running = false;
        r.on(Input::Ended);
        r.facts.running = true;
        assert_eq!(r.on(Input::Look), ["ask x2"]);
        // The relay says `handed` now, so the agent could read the text by its number meanwhile.
        assert_eq!(r.reported(1, State::Handed), [""; 0]);
        r.answer("x2", false);
        assert_eq!(r.on(Input::Fetched { number: 1, answer: Ok(delivery(1, State::Handed)) }), ["report 1 handed"]);
        assert_eq!(r.reported(1, State::Handed), [r#"ai-env: message 1 from "lead" (6 B)"#, "give x3 again"]);
    }

    #[test]
    fn a_message_that_another_program_had_says_again_and_one_that_is_in_work_here_is_no_new_one() {
        // From the listener, or only from the relay's answer to the fetch.
        for (head, state) in [(true, State::Handed), (false, State::Handed), (false, State::WaitingOwner)] {
            let mut r = rig();
            r.on(Input::Head { number: 1, from: "lead".into(), again: head });
            r.answer("x1", false);
            r.on(Input::Fetched { number: 1, answer: Ok(delivery(1, state)) });
            assert_eq!(r.reported(1, State::Handed)[1], "give x2 again");
        }
        // The relay names what is not at its end after each new connection.
        let mut r = rig();
        let u = r.given(1);
        let again = Input::Head { number: 1, from: "lead".into(), again: true };
        for _ in 0..2 {
            r.on(Input::Connected);
            assert_eq!(r.on(again.clone()), [""; 0]);
            r.life(&u, Life::Started);
        }
        r.result(&[&u], true);
        assert_eq!(r.on(again.clone()), [""; 0], "its end is on the way");
        r.reported(1, State::Confirmed);
        // The list was older than the report: the fetch shows the end.
        let asked = r.on(again);
        r.answer(asked[0].strip_prefix("ask ").unwrap(), false);
        assert_eq!(r.on(Input::Fetched { number: 1, answer: Ok(delivery(1, State::Confirmed)) }), [""; 0]);
        assert_eq!(r.open(), 0);
    }

    #[test]
    fn a_withdrawn_message_is_dropped_before_it_is_given_and_goes_on_after() {
        let mut r = rig();
        r.head(1);
        r.head(2);
        assert_eq!(r.on(Input::Withdrawn { number: 2 }), [""; 0]);
        let all = r.on(Input::Withdrawn { number: 1 });
        assert!(all.is_empty() && r.open() == 0, "{all:?}");
        let u = r.given(3);
        assert_eq!(r.on(Input::Withdrawn { number: 3 }), [""; 0]);
        r.life(&u, Life::Started);
        assert_eq!(r.result(&[&u], true), [format!("retire {u}"), "report 3 confirmed".into()]);
        r.reported(3, State::Confirmed);
        // Given and taken back by Stop, it is not given again.
        let u = r.given(4);
        r.on(Input::Withdrawn { number: 4 });
        r.on(Input::Stop);
        assert_eq!(r.life(&u, Life::Cancelled), [format!("retire {u}")]);
        assert_eq!(r.open(), 0);
    }

    #[test]
    fn a_report_that_fails_is_repeated_with_the_newest_state_and_holds_nothing_up() {
        let mut r = rig();
        let u = r.given(1);
        r.life(&u, Life::Started);
        r.facts.question = true;
        r.on(Input::Look);
        r.facts.question = false;
        assert_eq!(r.on(Input::Reported { number: 1, state: State::WaitingOwner, answer: Err(busy()) }), [""; 0], "the relay has it as handed, which is right");
        assert_eq!(r.result(&[&u], true)[1], "report 1 confirmed");
        r.on(Input::Reported { number: 1, state: State::Confirmed, answer: Err(Failure::here("no route")) });
        let asked = r.head(2);
        r.give(2, &asked);
        assert_eq!(r.later(29), [""; 0]);
        assert_eq!(r.h.wake_at(), Some(r.now.at + Duration::from_secs(1)));
        assert_eq!(r.later(1), ["report 1 confirmed"]);
        r.on(Input::Reported { number: 1, state: State::Confirmed, answer: Err(busy()) });
        assert_eq!(r.on(Input::Connected), ["report 1 confirmed"], "at once when the relay is there again");
        // The relay has its own end for it: nothing more is said.
        r.on(Input::Reported { number: 1, state: State::Confirmed, answer: Err(Failure::of(Code::BadState, "it has expired")) });
        assert_eq!((r.open(), r.later(1_000)), (1, vec![]));
    }

    #[test]
    fn a_relay_that_does_not_serve_is_asked_again_later_and_one_bad_message_does_not_hold_up_the_others() {
        let mut r = rig();
        r.head(1);
        r.head(2);
        let mut id = "x1".to_string();
        for pause in [30, 60, 120] {
            assert_eq!(r.answer(&id, false), ["fetch 1"], "{pause}: the order holds");
            assert_eq!(r.on(Input::Fetched { number: 1, answer: Err(busy()) }), [""; 0]);
            assert_eq!(r.later(pause - 1), [""; 0]);
            id = r.later(1)[0].strip_prefix("ask ").unwrap().to_string();
        }
        assert_eq!(r.answer(&id, false), ["fetch 2"], "after three failures the next one");
        r.fetched(2);
        // The report fails: nothing is given.
        assert_eq!(r.on(Input::Reported { number: 2, state: State::Handed, answer: Err(busy()) }), [""; 0]);
        assert!(r.h.given().is_empty());
        let asked = r.on(Input::Connected);
        r.answer(asked[0].strip_prefix("ask ").unwrap(), false);
        // Gone, or at its end.
        assert!(r.on(Input::Fetched { number: 1, answer: Err(Failure::of(Code::NoSuchMessage, "no such message")) })[0].starts_with("ask"));
        assert_eq!(r.open(), 1);
        // Claude does not answer: asked again after a while, with another id.
        let mut waits = Vec::new();
        for _ in 0..10 {
            assert_eq!(r.later(119), [""; 0]);
            assert_eq!(r.later(1), [""; 0]);
            let until = r.h.wake_at().unwrap() - r.now.at;
            waits.push(until.as_secs());
            assert!(r.later(until.as_secs())[0].starts_with("ask"));
        }
        assert_eq!(waits, [30, 60, 120, 240, 480, 960, 1_920, 3_840, 7_680, 7_680], "a VM that sleeps is not woken up all the time");
    }

    /// Its connection comes back every minute, and it never has a message's text.
    #[test]
    fn a_relay_that_comes_and_goes_wakes_the_vm_ever_more_seldom() {
        let mut r = rig();
        let mut asks = Vec::new();
        for minute in 1..=1_200u32 {
            let mut all = r.later(60);
            all.extend(r.on(Input::Connected));
            all.extend(r.head(1));
            for id in all.iter().filter_map(|w| w.strip_prefix("ask ")) {
                asks.push(minute);
                assert_eq!(r.answer(id, false), ["fetch 1"]);
                r.on(Input::Fetched { number: 1, answer: Err(busy()) });
            }
        }
        assert_eq!(asks, [1, 2, 3, 4, 6, 10, 18, 34, 66, 130, 258, 386, 514, 642, 770, 898, 1_026, 1_154], "the minutes of 20 hours");
        // Once a message was given, the next connection is a reason to try at once again.
        let asked = r.later(8_000);
        r.give(1, &asked);
        let asked = r.head(2);
        r.answer(asked[0].strip_prefix("ask ").unwrap(), false);
        r.on(Input::Fetched { number: 2, answer: Err(busy()) });
        assert_eq!(r.on(Input::Look), [""; 0]);
        assert!(r.on(Input::Connected)[0].starts_with("ask"));
    }

    /// The relay was away for hours, or cannot serve one message: the pause is up to two hours by then. A new message and a line
    /// of the owner's are tried at once all the same, and after his line a new connection counts again.
    #[test]
    fn a_long_pause_ends_with_a_new_message_and_with_the_owners_line() {
        let fails = |r: &mut Rig, asked: &[String]| {
            r.answer(asked[0].strip_prefix("ask ").unwrap(), false);
            r.on(Input::Fetched { number: 1, answer: Err(busy()) });
        };
        let after_hours = || {
            let mut r = rig();
            let mut asked = r.head(1);
            for _ in 0..12 {
                fails(&mut r, &asked);
                asked = r.on(Input::Connected);
                asked.extend(r.later(7_680));
            }
            fails(&mut r, &asked);
            assert_eq!((r.on(Input::Connected), r.head(1), r.later(7_679)), (vec![], vec![], vec![]), "the pause is long, and it has ended early once");
            r
        };
        let mut r = after_hours();
        let asked = r.head(2);
        assert_eq!(r.answer(asked[0].strip_prefix("ask ").unwrap(), false), ["fetch 2"], "the one that was never tried");
        let mut r = after_hours();
        let asked = r.on(Input::OwnerWrote);
        fails(&mut r, &asked);
        assert_eq!(r.later(1_000), [""; 0], "it goes on where it was");
        assert!(r.on(Input::Connected)[0].starts_with("ask"));
    }

    /// The frames of a line's life are not documented: a Claude without them must not leave a line open for ever.
    #[test]
    fn a_claude_that_does_not_say_what_it_took_is_asked() {
        let mut r = rig();
        let (a, b) = (r.given(1), r.given(2));
        assert_eq!(r.result(&[&a], true), [format!("retire {a}"), "report 1 confirmed".into()], "the one that began the turn is named");
        r.reported(1, State::Confirmed);
        r.facts.owner_waits = true;
        assert_eq!(r.later(300), [""; 0], "a turn of the owner's goes on");
        r.facts.owner_waits = false;
        assert_eq!(r.on(Input::Look), [format!("cancel x5 {b}")]);
        assert_eq!(r.answer("x5", false), [""; 0], "taken, unseen");
        assert_eq!(r.later(3_599), [""; 0]);
        assert_eq!(r.later(1), [format!("retire {b}"), "report 2 failed".into()]);
        // One that really waits comes back.
        let c = r.given(3);
        r.result(&["o1"], true);
        assert_eq!(r.later(300), [format!("cancel x8 {c}")]);
        assert_eq!(r.answer("x8", true), [format!("retire {c}"), "ask x9".into()]);
    }

    #[test]
    fn a_name_that_is_given_up_leaves_no_line_open() {
        let mut r = rig();
        let (a, b) = (r.given(1), r.given(2));
        r.life(&a, Life::Started);
        r.head(3);
        let left = |r: Rig| {
            let (all, works) = r.h.leave(r.facts);
            (words(&all), works)
        };
        assert_eq!(left(r), (vec!["report 1 failed".into(), format!("cancel x6 {b}"), format!("retire {b}")], vec![a]), "what runs is open until the turn's end");
        let mut r = rig();
        let a = r.given(1);
        r.life(&a, Life::Started);
        r.result(&[&a], true);
        assert_eq!(left(r), (vec!["report 1 confirmed".into()], vec![]), "its end was on the way");
        let mut r = rig();
        let a = r.given(1);
        r.facts.running = false;
        r.on(Input::Ended);
        assert_eq!(left(r), (vec![format!("retire {a}")], vec![]));
        // Written again after a move, and not begun with again.
        let mut r = rig();
        let a = r.given(1);
        r.life(&a, Life::Started);
        r.on(Input::Ended);
        assert_eq!(left(r), (vec![format!("cancel x3 {a}"), format!("retire {a}"), "report 1 failed".into()], vec![]));
    }

    #[test]
    fn the_frames_are_read_as_they_are() {
        let of = |line: &str| heard(&classify_child(line.as_bytes()), line.as_bytes());
        let result = |rest: &str| of(&format!(r#"{{"type":"result",{rest}}}"#));
        assert!(matches!(result(r#""subtype":"success","is_error":false,"user_message_uuid":"o","user_message_uuids":["a","o"]"#), Some(Heard::Result { uuids, ok: true, limit: None }) if uuids == ["a", "o", "o"]));
        assert!(matches!(result(r#""subtype":"error_during_execution","is_error":true"#), Some(Heard::Result { ok: false, limit: None, .. })));
        assert!(matches!(result(r#""subtype":"error_max_turns","is_error":false"#), Some(Heard::Result { ok: false, .. })));
        assert!(matches!(result(r#""subtype":"success","is_error":true,"result":"API Error: 500""#), Some(Heard::Result { ok: false, limit: None, .. })));
        assert!(matches!(of(include_str!("../../../../tests/fixtures/claude/usage-limit-result-2.1.305.json").trim_end()), Some(Heard::Result { ok: false, limit: Some(_), .. })));
        assert!(matches!(of(r#"{"type":"command_lifecycle","command_uuid":"a","state":"started","session_id":"s"}"#), Some(Heard::Life { uuid, state: Life::Started }) if uuid == "a"));
        assert!(matches!(of(r#"{"type":"control_response","response":{"subtype":"success","request_id":"c","response":{"cancelled":true,"message_uuid":"a"}}}"#), Some(Heard::Answer { id, cancelled: true }) if id == "c"));
        assert!(matches!(of(r#"{"type":"control_response","response":{"subtype":"error","request_id":"c","error":"Unsupported control request subtype: x"}}"#), Some(Heard::Answer { cancelled: false, .. })));
        assert!(matches!(of(r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":1792836000}}"#), Some(Heard::Refused(_))));
        for nothing in [
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed"}}"#,
            r#"{"type":"command_lifecycle","command_uuid":"a","state":"dreamt"}"#,
            r#"{"type":"command_lifecycle","state":"started"}"#,
            r#"{"type":"stream_event","event":"command_lifecycle"}"#,
            r#"{"type":"user","uuid":"a","isReplay":true}"#,
            "command_lifecycle",
        ] {
            assert!(of(nothing).is_none(), "{nothing}");
        }
    }
}

/// Random days of a chat: the relay, Claude as the lab saw it (its life of a line, its results, its Stop), and the pump's
/// part with the real `HostState`. After every step what must always hold is checked, and from every end a healthy world
/// leads to nothing open.
#[cfg(test)]
mod walk {
    use super::tests::{counted, delivery};
    use super::*;
    use crate::bridge::hoststate::{ChildVerdict, HostState, Swallowed};
    use crate::wire::claude::{classify_child, classify_host};
    use serde_json::{json, Value};
    use std::collections::VecDeque;

    struct Dice(u64);

    impl Dice {
        fn upto(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) % n as u64) as usize
        }
    }

    /// A user line as Claude keeps it: the message's number when it is an agent's.
    #[derive(Debug, Clone)]
    struct Line {
        uuid: String,
        agents: Option<u64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum End {
        Good,
        Bad,
        Limit,
    }

    #[derive(Debug, Default)]
    struct Claude {
        /// Written and not read; said and not seen.
        inbox: VecDeque<Bytes>,
        out: VecDeque<Value>,
        had: BTreeSet<String>,
        queue: VecDeque<Line>,
        turn: Option<Vec<Line>>,
        question: Option<String>,
        questions: usize,
    }

    impl Claude {
        fn says(&mut self, line: &Line, state: &str) {
            self.out.push_back(json!({"type": "command_lifecycle", "command_uuid": line.uuid, "state": state}));
        }

        fn echo(&mut self, line: &Line) {
            self.out.push_back(json!({"type": "user", "uuid": line.uuid, "isReplay": true}));
        }

        fn answer(&mut self, id: &Value, response: Value) {
            self.out.push_back(json!({"type": "control_response", "response": {"subtype": "success", "request_id": id, "response": response}}));
        }

        fn start(&mut self) {
            if self.turn.is_none() {
                if let Some(line) = self.queue.pop_front() {
                    self.says(&line, "started");
                    self.out.push_back(json!({"type": "system", "subtype": "init", "session_id": "s"}));
                    if line.agents.is_none() {
                        self.echo(&line);
                    }
                    self.turn = Some(vec![line]);
                }
            }
        }

        /// A tool ends: what waits goes into the turn.
        fn take(&mut self) {
            if self.turn.is_some() && self.question.is_none() {
                for line in std::mem::take(&mut self.queue) {
                    self.echo(&line);
                    self.says(&line, "started");
                    self.says(&line, "completed");
                    self.turn.as_mut().unwrap().push(line);
                }
            }
        }

        /// The turn's end.
        fn finish(&mut self, end: End, stopped: bool) {
            if self.question.is_some() && !stopped {
                return;
            }
            self.question = None;
            let Some(lines) = self.turn.take() else { return };
            let names: Vec<&String> = lines.iter().enumerate().filter(|(i, l)| *i == 0 || l.agents.is_none()).map(|(_, l)| &l.uuid).collect();
            let mut result = json!({"type": "result", "subtype": if stopped { "error_during_execution" } else { "success" }, "is_error": end != End::Good, "user_message_uuids": names, "user_message_uuid": names.last()});
            if end == End::Limit {
                (result["api_error"], result["result"]) = (json!("usage_limit_reached"), json!("You've hit your weekly limit"));
            }
            // For the walk alone, which knows from here whose turn it was.
            result["agents"] = lines.iter().filter_map(|l| l.agents).collect();
            result["good"] = json!(end == End::Good);
            self.out.push_back(result);
            self.says(&lines[0], if stopped { "cancelled" } else { "completed" });
            self.start();
        }
    }

    struct World {
        dice: Dice,
        h: HandOver,
        host: HostState,
        now: Now,
        claude: Option<Claude>,
        /// Between two processes: with the open lines, or until the owner writes.
        moving: bool,
        lost: bool,
        held: bool,
        closing: bool,
        account: &'static str,
        ids: usize,
        gen: u32,
        relay: BTreeMap<u64, State>,
        /// The listener's channel, and the calls that have not ended.
        events: VecDeque<Input>,
        calls: Vec<Do>,
        stopped: bool,
        /// The Stop reached Claude, and the owner has written nothing since.
        quiet: bool,
        /// The messages that Claude had when the owner pressed Stop, or "Send now" and Claude ended a turn for it or was lost before
        /// it said so; those that had a "Send now" without an answer; and those that Claude was asked to give back and had taken.
        let_go: BTreeSet<u64>,
        pressed: BTreeSet<u64>,
        asked: BTreeMap<String, u64>,
        late: BTreeSet<u64>,
        /// The owner's removals that have no answer: the request, and the line.
        removals: BTreeMap<String, String>,
        // What was seen of each message.
        uuids: BTreeMap<String, u64>,
        written: BTreeSet<u64>,
        read: BTreeSet<u64>,
        /// Whether the last turn that the wrapper saw end was a good one.
        good: BTreeMap<u64, bool>,
        ends: BTreeMap<u64, State>,
        told: Vec<String>,
        /// Lines of ours that a move wrote again, and how often the chat was closed.
        moved: usize,
        closed: usize,
        /// Lines that the owner removed in time.
        removed: usize,
    }

    impl World {
        fn new(seed: u64) -> World {
            World {
                dice: Dice(seed),
                h: HandOver::new(counted()),
                host: HostState::new(),
                now: Now { at: Instant::now(), unix: 1_798_000_000 },
                claude: Some(Claude::default()),
                moving: false,
                lost: false,
                held: false,
                closing: false,
                account: "a",
                ids: 0,
                gen: 1,
                relay: BTreeMap::new(),
                events: VecDeque::new(),
                calls: Vec::new(),
                stopped: false,
                quiet: false,
                let_go: BTreeSet::new(),
                pressed: BTreeSet::new(),
                asked: BTreeMap::new(),
                late: BTreeSet::new(),
                removals: BTreeMap::new(),
                uuids: BTreeMap::new(),
                written: BTreeSet::new(),
                read: BTreeSet::new(),
                good: BTreeMap::new(),
                ends: BTreeMap::new(),
                told: Vec::new(),
                moved: 0,
                closed: 0,
                removed: 0,
            }
        }

        fn facts(&self) -> Facts<'static> {
            let running = self.claude.is_some();
            let ready = running && !self.held && !self.host.replaying() && !self.closing;
            Facts { running, ready, question: running && !self.host.child_requests().is_empty(), lost: self.lost, owner_waits: self.host.owner_waits(), closing: self.closing, account: running.then_some(self.account) }
        }

        fn write(&mut self, line: Bytes) {
            self.claude.as_mut().expect("nothing is written to a process that is gone").inbox.push_back(line);
        }

        fn tell(&mut self, input: Input) {
            self.told.push(format!("{input:?}"));
            let facts = self.facts();
            for what in self.h.on(self.now, facts, input) {
                self.told.push(format!("  {what:?}"));
                match what {
                    Do::Ask { id } => {
                        assert!(facts.ready, "a parked or dead chat is asked");
                        let line = self.host.own_status(&id);
                        self.write(line);
                    }
                    Do::Cancel { id, uuid } => {
                        self.asked.insert(id.clone(), self.uuids[&uuid]);
                        let line = self.host.own_cancel(&id, &uuid);
                        self.write(line);
                    }
                    Do::Give { uuid, line, again } => {
                        let number = envelope_of(&line)["number"].as_u64().unwrap();
                        assert!(facts.ready && !facts.question && !self.stopped, "given at a bad moment");
                        assert!(self.h.cancels.is_empty(), "{number} is given while Claude is asked for others");
                        let waits = self.h.messages.iter().find(|(n, m)| **n < number && matches!(m.stage, Stage::Waiting) && m.failures == 0 && !self.relay[*n].is_final());
                        assert!(waits.is_none(), "{number} is given before {waits:?}");
                        assert!(self.relay[&number] != State::Stored, "given before the relay has it");
                        assert!(says_again(&again), "a move would give it again without a word");
                        assert!(!self.written.contains(&number) || says_again(&line), "given again without a word");
                        assert!(self.uuids.insert(uuid.clone(), number).is_none(), "a uuid twice");
                        self.written.insert(number);
                        self.host.own_line(&uuid, again);
                        self.write(line);
                    }
                    Do::Retire { uuid } => assert!(self.host.retire_own(&uuid), "a line that was not open"),
                    Do::Report { number, state } => {
                        assert!(!self.calls.iter().any(|c| matches!(c, Do::Report { number: n, .. } if *n == number)), "two reports at a time");
                        if state.is_final() {
                            assert!(*self.ends.entry(number).or_insert(state) == state, "two ends");
                            let good = self.good.get(&number);
                            assert!((state == State::Confirmed) == (good == Some(&true)), "{number} is {state:?}, and its turn was good: {good:?}");
                            assert!(state == State::Confirmed || !self.closing, "a chat that is closed is no failure of {number}");
                        }
                        self.calls.push(Do::Report { number, state });
                    }
                    Do::Fetch { .. } => self.calls.push(what),
                    Do::Note(text) => assert!(text.starts_with("ai-env: ")),
                }
            }
            for (number, m) in &self.h.messages {
                if matches!(m.stage, Stage::Ended) && m.want == Some(State::Failed) {
                    let why = self.good.get(number) == Some(&false) || self.let_go.contains(number) || self.late.contains(number);
                    assert!(why, "{number} has failed, and nobody ended it");
                }
            }
            let mut open: Vec<&str> = self.host.outstanding().iter().filter(|l| l.ours).filter_map(|l| l.uuid.as_deref()).collect();
            let mut given: Vec<&str> = self.h.messages.values().filter_map(|m| if let Stage::Given(g) = &m.stage { Some(g.uuid.as_str()) } else { None }).collect();
            open.sort_unstable();
            given.sort_unstable();
            assert_eq!(open, given, "the list of open lines");
            assert!(given.len() <= GIVEN_MAX);
            assert!(self.h.wake_at().is_none_or(|t| t > self.now.at), "a time that has passed would wake the pump for ever");
        }

        fn id(&mut self) -> String {
            self.ids += 1;
            format!("w{}", self.ids)
        }

        // -- the relay --

        fn send(&mut self) {
            let number = self.relay.len() as u64 + 1;
            // Now and then one that a program before this one had.
            let state = if self.dice.upto(5) == 0 { State::Handed } else { State::Stored };
            if state == State::Handed {
                self.written.insert(number);
            }
            self.relay.insert(number, state);
            self.events.push_back(Input::Head { number, from: "lead".into(), again: state == State::Handed });
        }

        fn expire(&mut self) {
            let open: Vec<u64> = self.relay.iter().filter(|(_, s)| !s.is_final()).map(|(n, _)| *n).collect();
            if !open.is_empty() {
                let number = open[self.dice.upto(open.len())];
                self.relay.insert(number, State::Expired);
                self.events.push_back(Input::Withdrawn { number });
            }
        }

        fn connect_again(&mut self) {
            self.events.clear();
            self.events.push_back(Input::Connected);
            self.events.extend(self.relay.iter().filter(|(_, s)| !s.is_final()).map(|(n, s)| Input::Head { number: *n, from: "lead".into(), again: *s != State::Stored }));
        }

        /// Another program receives for a while, and is given some; then the owner takes the name back.
        fn elsewhere(&mut self) {
            self.events.clear();
            self.tell(Input::Elsewhere);
            for _ in 0..self.dice.upto(4) {
                self.flows();
            }
            for number in 1..=self.relay.len() as u64 {
                if self.relay[&number] == State::Stored && self.dice.upto(2) == 0 {
                    self.relay.insert(number, State::Handed);
                    self.written.insert(number);
                }
            }
            self.connect_again();
        }

        fn event(&mut self) {
            if let Some(event) = self.events.pop_front() {
                self.tell(event);
            }
        }

        /// A call ends: served, refused, or served with an answer that was lost.
        fn call(&mut self, luck: usize) {
            if self.calls.is_empty() {
                return;
            }
            let at = self.dice.upto(self.calls.len());
            let input = match self.calls.remove(at) {
                Do::Fetch { number } => Input::Fetched { number, answer: if luck > 0 { Err(Failure::of(Code::Busy, "busy")) } else { Ok(delivery(number, self.relay[&number])) } },
                Do::Report { number, state } => {
                    let old = self.relay[&number];
                    let answer = if luck == 1 {
                        Err(Failure::of(Code::Off, "off"))
                    } else if !old.may_become(state) {
                        Err(Failure::of(Code::BadState, "it is at its end"))
                    } else {
                        self.relay.insert(number, state);
                        if luck == 2 { Err(Failure { unsure: true, ..Failure::here("no answer") }) } else { Ok(state) }
                    };
                    Input::Reported { number, state, answer }
                }
                _ => unreachable!(),
            };
            self.tell(input);
        }

        // -- the owner --

        fn writes(&mut self) {
            if self.moving {
                return;
            }
            (self.stopped, self.quiet) = (false, false);
            self.tell(Input::OwnerWrote);
            if self.lost {
                self.lost = false;
                self.begin();
            }
            let line = json!({"type": "user", "uuid": self.id(), "message": {"role": "user", "content": "x"}}).to_string();
            self.host.on_host_frame(&classify_host(line.as_bytes()), line.as_bytes());
            self.write(line.into());
            self.tell(Input::Look);
        }

        fn stops(&mut self) {
            if self.lost {
                return;
            }
            self.stopped = true;
            self.let_go.extend(self.h.given().into_iter().map(|(number, _)| number));
            self.tell(Input::Stop);
            let line = json!({"type": "control_request", "request_id": self.id(), "request": {"subtype": "interrupt"}}).to_string();
            self.host.on_host_frame(&classify_host(line.as_bytes()), line.as_bytes());
            if self.claude.is_some() {
                self.write(line.into());
            }
        }

        /// One of his open lines, by the uuid that Cursor knows: a new one, or any.
        fn his_line(&mut self) -> Option<String> {
            if self.moving || self.lost {
                return None;
            }
            if self.dice.upto(2) == 0 {
                self.writes();
            }
            let open: Vec<String> = self.host.outstanding().iter().filter(|l| !l.ours).filter_map(|l| l.uuid.clone()).collect();
            (!open.is_empty()).then(|| open[self.dice.upto(open.len())].clone())
        }

        /// A request about that line goes to Claude.
        fn asks(&mut self, id: &str, request: &Value) {
            let line = json!({"type": "control_request", "request_id": id, "request": request}).to_string();
            let frame = classify_host(line.as_bytes());
            self.host.on_host_frame(&frame, line.as_bytes());
            let line = self.host.for_child(&frame, line.as_bytes()).unwrap_or_else(|| line.clone().into());
            self.write(line);
            self.tell(Input::Look);
        }

        /// A line of his is not to wait for the turn's end.
        fn sends_now(&mut self) {
            let Some(named) = self.his_line() else { return };
            self.pressed.extend(self.h.given().into_iter().map(|(number, _)| number));
            self.tell(Input::SendNow);
            let id = self.id();
            self.asks(&id, &json!({"subtype": "interrupt", "send_now": true, "message_uuid": named}));
        }

        fn removes(&mut self) {
            let Some(named) = self.his_line() else { return };
            let id = self.id();
            self.removals.insert(id.clone(), named.clone());
            self.asks(&id, &json!({"subtype": "cancel_async_message", "message_uuid": named}));
        }

        fn answers(&mut self) {
            let Some(id) = self.host.child_requests().keys().next().cloned() else { return };
            let line = json!({"type": "control_response", "response": {"subtype": "success", "request_id": id, "response": {"behavior": "allow"}}}).to_string();
            self.host.on_host_frame(&classify_host(line.as_bytes()), line.as_bytes());
            if self.claude.is_some() {
                self.write(line.into());
            }
            self.tell(Input::Look);
        }

        // -- Claude --

        fn reads(&mut self) {
            let Some(c) = &mut self.claude else { return };
            let Some(line) = c.inbox.pop_front() else { return };
            let v: Value = serde_json::from_slice(&line).unwrap();
            let (id, request) = (&v["request_id"], &v["request"]);
            match (v["type"].as_str().unwrap(), request["subtype"].as_str()) {
                ("control_request", Some("mcp_status")) => c.answer(id, json!({"mcpServers": []})),
                ("control_request", Some("cancel_async_message")) => {
                    assert!(c.had.contains(request["message_uuid"].as_str().unwrap()), "a line that this Claude does not know");
                    let at = c.queue.iter().position(|l| l.uuid == request["message_uuid"]);
                    if let Some(line) = at.and_then(|i| c.queue.remove(i)) {
                        c.says(&line, "cancelled");
                        c.answer(id, json!({"cancelled": true}));
                    } else {
                        c.answer(id, json!({"cancelled": false}));
                    }
                }
                ("control_request", Some("interrupt")) => {
                    let queued: Vec<&String> = c.queue.iter().map(|l| &l.uuid).collect();
                    if request["send_now"] == true {
                        // It ends a turn only for a line that waits, and not always then. A move repeats it also for a line that has
                        // ended.
                        let named = request["message_uuid"].as_str();
                        assert!(named.is_some_and(|n| c.had.contains(n)) || !self.host.outstanding().iter().any(|l| l.uuid.as_deref() == named), "a line that this Claude does not know");
                        let at = c.queue.iter().position(|l| request["message_uuid"] == l.uuid.as_str());
                        let what = if at.is_none() { "nothing_waiting" } else { ["stopped", "stopped", "delivering"][self.dice.upto(3)] };
                        let answer = json!({"send_now": what, "still_queued": queued});
                        c.answer(id, answer);
                        if let Some(at) = at {
                            assert!(c.queue.iter().take(at).all(|l| l.agents.is_none()), "an agent's line starts before the owner's that goes now");
                        }
                        if what == "stopped" {
                            c.finish(End::Bad, true);
                        }
                    } else {
                        let answer = json!({"still_queued": queued});
                        c.answer(id, answer);
                        assert!(c.queue.iter().all(|l| l.agents.is_none()), "an agent's line starts after Stop");
                        let last = !c.inbox.iter().any(|l| serde_json::from_slice::<Value>(l).unwrap()["request"]["subtype"] == "interrupt");
                        self.quiet |= last && self.stopped;
                        c.finish(End::Bad, true);
                    }
                }
                ("control_request", _) => c.answer(id, json!({})),
                ("control_response", _) => c.question = None,
                ("user", _) => {
                    let agents = (v["isSynthetic"] == true).then(|| envelope_of(&line)["number"].as_u64().unwrap());
                    let entry = Line { uuid: v["uuid"].as_str().unwrap().into(), agents };
                    if let Some(number) = agents {
                        assert!(!self.quiet, "an agent's line after Stop");
                        assert!(self.read.insert(number) || says_again(&line), "Claude reads {number} twice without a word");
                    }
                    assert!(c.had.insert(entry.uuid.clone()), "a used uuid is never carried out");
                    c.says(&entry, "queued");
                    c.queue.push_back(entry);
                    c.start();
                }
                other => panic!("{other:?}"),
            }
        }

        fn works(&mut self, what: usize) {
            let Some(c) = &mut self.claude else { return };
            match what {
                0 | 1 => c.take(),
                2 if c.turn.is_some() && c.question.is_none() => {
                    c.questions += 1;
                    let id = format!("q{}-{}", self.gen, c.questions);
                    c.out.push_back(json!({"type": "control_request", "request_id": id, "request": {"subtype": "can_use_tool"}}));
                    c.question = Some(id);
                }
                _ => c.finish([End::Good, End::Good, End::Bad, End::Limit][what % 4], false),
            }
        }

        /// The pump sees one frame.
        fn sees(&mut self) {
            let Some(frame) = self.claude.as_mut().and_then(|c| c.out.pop_front()) else { return };
            for number in frame["agents"].as_array().into_iter().flatten() {
                self.good.insert(number.as_u64().unwrap(), frame["good"] == true);
            }
            let line = Bytes::from(frame.to_string());
            let line = self.host.restore_resent(&line).unwrap_or(line);
            let frame = classify_child(&line);
            let verdict = self.host.on_child_frame(&frame, &line);
            if !matches!(verdict, ChildVerdict::Swallow(_)) && !matches!(frame, ChildFrame::Result { .. }) {
                let text = String::from_utf8_lossy(&line).into_owned();
                assert!(!self.uuids.keys().any(|u| text.contains(&format!("\"{u}\""))), "Cursor sees a line of ours: {text}");
            }
            if let Ok(v) = serde_json::from_slice::<Value>(&line) {
                let answer = &v["response"]["response"];
                let asked = v["response"]["request_id"].as_str().and_then(|id| self.asked.remove(id));
                self.late.extend(asked.filter(|_| answer["cancelled"] != true));
                if let Some(line) = v["response"]["request_id"].as_str().and_then(|id| self.removals.remove(id)) {
                    assert!(answer["cancelled"] != true || !self.host.outstanding().iter().any(|l| l.uuid.as_ref() == Some(&line)), "a line that the owner removed is open");
                    self.removed += usize::from(answer["cancelled"] == true);
                }
                match answer["send_now"].as_str() {
                    Some("stopped") => self.let_go.append(&mut self.pressed),
                    // With one more press on its way both answers count for the same messages.
                    Some(_) if !self.claude.as_ref().is_some_and(|c| c.inbox.iter().chain(&c.out.iter().map(|v| v.to_string().into()).collect::<Vec<Bytes>>()).any(|l| String::from_utf8_lossy(l).contains("\"send_now\""))) => self.pressed.clear(),
                    _ => {}
                }
            }
            let own = verdict == ChildVerdict::Swallow(Swallowed::Own);
            let heard = heard(&frame, &line).filter(|h| own || !matches!(h, Heard::Answer { .. }));
            self.tell(heard.map_or(Input::Look, Input::Heard));
        }

        fn dies(&mut self) {
            if self.claude.take().is_none() {
                return;
            }
            let owners = self.host.owner_waits();
            self.let_go.append(&mut self.pressed);
            self.removals.clear();
            self.tell(Input::Ended);
            self.moving = !self.host.outstanding().is_empty();
            assert!(!self.moving || owners || !self.stopped, "what the owner stopped starts a move");
            self.lost = !self.moving;
            self.host.cancel_child_requests();
            self.tell(Input::Look);
        }

        fn begin(&mut self) {
            self.gen += 1;
            self.claude = Some(Claude::default());
            self.host.begin_gen(self.gen);
            self.moved += self.host.outstanding().iter().filter(|l| l.ours).count();
            let ids = &mut self.ids;
            let lines = self.host.replay_move(&mut || {
                *ids += 1;
                format!("w{ids}")
            });
            self.claude.as_mut().unwrap().inbox.extend(lines);
            self.host.fail_in_flight();
        }

        fn arrives(&mut self) {
            if std::mem::take(&mut self.moving) {
                self.begin();
                self.tell(Input::Look);
            }
        }

        /// Cursor closes the chat, and somebody opens it again: another program, which knows only what the relay says.
        fn closes(&mut self) {
            if self.claude.is_none() {
                return;
            }
            self.stops();
            for _ in 0..self.dice.upto(6) {
                self.reads();
                self.sees();
            }
            self.closing = true;
            self.tell(Input::Look);
            self.flows();
            self.passes(10);
            self.flows();
            self.dies();
            for call in std::mem::take(&mut self.calls) {
                if let Do::Report { number, state } = call {
                    if self.dice.upto(2) == 0 && self.relay[&number].may_become(state) {
                        self.relay.insert(number, state);
                    }
                }
            }
            let relay = &self.relay;
            self.ends.retain(|number, _| relay[number].is_final());
            self.closed += 1;
            let (program, mut n) = (self.closed, 0);
            self.h = HandOver::new(Box::new(move || {
                n += 1;
                format!("y{program}-{n}")
            }));
            (self.host, self.claude, self.gen) = (HostState::new(), Some(Claude::default()), 1);
            (self.moving, self.lost, self.held, self.closing, self.stopped, self.quiet) = (false, false, false, false, false, false);
            self.connect_again();
        }

        fn passes(&mut self, s: u64) {
            let until = self.now.at + Duration::from_secs(s);
            let unix = self.now.unix + s;
            let mut wakes = 0;
            while let Some(at) = self.h.wake_at().filter(|t| *t <= until) {
                self.now = Now { at, unix: unix - (until - at).as_secs() };
                self.tell(Input::Look);
                wakes += 1;
                assert!(wakes < 1_000, "it wakes the pump without an end");
            }
            self.now = Now { at: until, unix };
            self.tell(Input::Look);
        }

        /// Things go their way for a while, in any order.
        fn flows(&mut self) {
            for _ in 0..=self.dice.upto(24) {
                match self.dice.upto(8) {
                    0 => self.event(),
                    1 | 2 => self.call(0),
                    3 | 4 => self.reads(),
                    _ => self.sees(),
                }
            }
        }

        fn step(&mut self) {
            match self.dice.upto(100) {
                0..=39 => self.flows(),
                40..=49 => self.send(),
                50 => self.expire(),
                51 if self.dice.upto(2) == 0 => self.elsewhere(),
                51 => self.connect_again(),
                52..=57 => {
                    let luck = self.dice.upto(4);
                    self.call(luck);
                }
                58..=62 => self.writes(),
                63..=65 => self.sends_now(),
                66 => self.removes(),
                67..=70 => self.stops(),
                71..=74 => self.answers(),
                75..=86 => {
                    let what = self.dice.upto(9);
                    self.works(what);
                }
                87..=88 => self.dies(),
                89..=92 => self.arrives(),
                93 => {
                    self.held = !self.held;
                    self.tell(Input::Look);
                }
                95 => self.closes(),
                94 => {
                    self.account = if self.account == "a" { "b" } else { "a" };
                    self.tell(Input::Look);
                }
                _ => {
                    let s = [1, 10, 40, 400, 4_000][self.dice.upto(5)];
                    self.passes(s);
                }
            }
        }

        fn done(&self) -> bool {
            self.h.messages.is_empty() && self.host.outstanding().is_empty() && self.relay.values().all(|s| s.is_final()) && self.events.is_empty() && self.calls.is_empty()
        }

        /// Everything works from here on, and the owner writes once.
        fn heals(&mut self) {
            self.held = false;
            self.arrives();
            self.connect_again();
            self.writes();
            for _ in 0..200 {
                if self.done() {
                    return;
                }
                while !self.events.is_empty() {
                    self.event();
                }
                while !self.calls.is_empty() {
                    self.call(0);
                }
                while self.claude.as_ref().is_some_and(|c| !c.inbox.is_empty()) {
                    self.reads();
                }
                self.works(0);
                self.works(4);
                while self.claude.as_ref().is_some_and(|c| !c.out.is_empty()) {
                    self.sees();
                }
                self.answers();
                self.passes(120);
            }
            panic!("not at an end: {:#?}\n{:#?}\n{:?}", self.h.messages, self.host.outstanding(), self.relay);
        }
    }

    fn envelope_of(line: &[u8]) -> Value {
        let v: Value = serde_json::from_slice(line).unwrap();
        serde_json::from_str(v["message"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    fn says_again(line: &[u8]) -> bool {
        envelope_of(line)["note"].as_str().unwrap().contains("handed over before")
    }

    #[test]
    fn whatever_happens_nothing_is_lost_doubled_or_left_open() {
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for seed in 0..600 {
            let mut w = World::new(seed);
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                for _ in 0..150 {
                    w.step();
                }
                w.heals();
            }));
            if let Err(why) = run {
                eprintln!("seed {seed}, the last steps:\n{}", w.told[w.told.len().saturating_sub(60)..].join("\n"));
                std::panic::resume_unwind(why);
            }
            for what in ["Give", "Cancel", "Confirmed }", "Failed }", "WaitingOwner }"] {
                *seen.entry(what).or_default() += w.told.iter().filter(|t| t.starts_with("  ") && t.contains(what)).count();
            }
            *seen.entry("a second time").or_default() += w.uuids.len() - w.uuids.values().collect::<BTreeSet<_>>().len();
            *seen.entry("after a move").or_default() += w.moved;
            *seen.entry("closed").or_default() += w.closed;
            *seen.entry("a press that ended nothing").or_default() += w.told.iter().filter(|t| t.contains("SentNow { ended: false }")).count();
            *seen.entry("removed").or_default() += w.removed;
        }
        assert!(seen.values().all(|n| *n > 50), "the walks go everywhere: {seen:?}");
    }
}
