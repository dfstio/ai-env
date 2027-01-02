//! The host-state recorder/replayer of the S2 pump: pure bookkeeping over the
//! frames `wire::claude` recognises, no I/O.
//!
//! The extension talks to ONE CLI process per session and sends
//! `initialize` exactly once. When the wrapper has to replace the child (the
//! S2 resume-seed retry; S6 gaps, S10 re-address and migration later), the
//! new child must be brought to the same state without the extension
//! noticing. This module records what the host said, and tells the pump what
//! to replay and which of the new child's frames to hide:
//!
//! * host → child: `initialize` (kept whole), the state requests of
//!   `wire::claude::STATE_SUBTYPES` (last value per `set_*` subtype; every
//!   `apply_flag_settings` in order, since each merges into the CLI's flag
//!   layer), every request id still unanswered (`pending`), and every user
//!   line no forwarded `result` has acknowledged yet (`outstanding`);
//! * a respawn replays `initialize` and the state requests under FRESH
//!   request ids (the caller mints uuid v7s), then re-sends every
//!   outstanding user line verbatim, in send order;
//! * the new child's answer to a fresh id is REWRITTEN to the original id
//!   when the extension is still waiting for that original (the first child
//!   died before answering — the S2 resume-miss path), and SWALLOWED when the
//!   original was already answered;
//! * the new child's first `system/init` is swallowed only when the first
//!   re-sent user line's turn had already started (an init was forwarded
//!   after that line): headless CLIs emit one init per turn, so the new
//!   child's first init belongs to that re-sent turn, whose init the webview
//!   already saw (each init sets `busy` and resets the turn bookkeeping); a
//!   turn that never started, or nothing re-sent, gets its init — as do all
//!   later inits;
//! * an `isReplay` user echo of a re-sent line is swallowed only when an echo
//!   for that uuid was already forwarded — the webview uses the echo to learn
//!   that a message was accepted and to mark the turn start, so an echo it
//!   never saw must reach it;
//! * pending host requests that are not replayed (`interrupt`,
//!   `mcp_message`, a superseded `set_*`, …) are failed towards the host with
//!   an error `control_response` (`fail_in_flight`), so nothing waits forever.
//!
//! S10 (§3.1) adds the other direction and a move's needs:
//! * the CLI's open requests to the host (`can_use_tool`, `hook_callback`,
//!   `mcp_message`, …), by id, until the host answers one, the CLI withdraws
//!   it (`control_cancel_request`) or, for a `can_use_tool`, a `result` ends
//!   its turn ([`HostState::child_requests`], which `bridge::park` reads);
//! * at a move they are withdrawn toward the host
//!   ([`HostState::cancel_child_requests`]: the extension dismisses the
//!   prompt), and a late host answer to one is dropped ([`HostVerdict::Drop`]):
//!   the re-run asks again under a new id;
//! * a move's replay sends a pending host `interrupt` again, in its place
//!   among the lines ([`HostState::replay_move`]), so the re-run turn ends
//!   interrupted and what the host wrote after it runs;
//! * what the swallow rules and a move did is counted ([`DupCounts`]: the
//!   census's `inits` and `echoes` parts).
//!
//! V3: the permission mode a replay sets is the one the CLI named last ([`HostState::follow_mode`]).
//!
//! M3: the lines and requests of the wrapper's own that `bridge::messenger::chat::state` asks for:
//! * an own line stands among the outstanding ones, in send order ([`HostState::own_line`]): a move writes it again, and
//!   the session is no more idle than with a line of the owner's. Only [`HostState::retire_own`] takes it off: a `result`
//!   does not always name it, and neither splices the other's lines;
//! * its echo and its `command_lifecycle` frames are swallowed ([`Swallowed::Own`]): the extension never sent it. The
//!   results that name it go through as they are;
//! * an own request ([`HostState::own_status`], [`HostState::own_cancel`]) is no request of the host's: it is not pending,
//!   it is not replayed, and its answer is swallowed.
//!
//! Every line crossing this API is WITHOUT its trailing `\n`.
use crate::bridge::registry::HostStateSnapshot;
use crate::wire::claude::{self, ChildFrame, HostFrame, CUMULATIVE_SUBTYPE, PERMISSION_MODE_SUBTYPE};
use crate::wire::redact::scrub;
use bytes::Bytes;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// At most this many `apply_flag_settings` requests are kept for a replay;
/// beyond it the two oldest are folded into one (a shallow merge of their
/// `settings` with `null`s kept — exactly what the CLI's flag layer does, so
/// the replayed state is unchanged; the folded entry keeps the newer id).
pub const MAX_CUMULATIVE: usize = 256;

/// The error text sent to the host for a request the respawned child will
/// never answer.
pub const RESPAWN_ERROR: &str = "ai-env-claude: child respawned";

/// The error text sent to the host for a replayed request the new child did
/// not answer before the replay deadline.
pub const REPLAY_TIMEOUT_ERROR: &str = "ai-env-claude: respawned child did not answer";

/// One host request kept for a replay: its subtype, the id the host used,
/// and the raw `request` object (re-sent byte-for-byte under a fresh id).
#[derive(Debug, Clone)]
pub struct Recorded {
    pub subtype: String,
    pub request_id: String,
    pub request: Box<RawValue>,
}

/// A host user line no forwarded `result` has acknowledged yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserLine {
    /// The webview-minted uuid (absent on some synthetic sends).
    pub uuid: Option<String>,
    /// The line exactly as the host wrote it (without `\n`).
    pub line: Bytes,
    /// A `system/init` was forwarded after this line (its turn started).
    pub turn_started: bool,
    /// M3: the wrapper wrote it, not the host.
    pub ours: bool,
    /// M3: its place among all lines and the host's requests about them.
    at: u64,
}

/// M3: a request of the host's about its lines: an `interrupt`, or a `cancel_async_message`.
#[derive(Debug, Clone)]
struct AboutLines {
    id: String,
    at: u64,
    request: Box<RawValue>,
    interrupt: bool,
    send_now: bool,
    /// The line that it names.
    line: Option<String>,
}

/// M3: what claude says became of a user line (`command_lifecycle`, capability `msg_lifecycle_v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Life {
    /// Read; it waits for the running turn or for one of its own.
    Queued,
    /// It started a turn, or went into the running one.
    Started,
    /// For a line that went into a running turn this comes at once, long before the turn ends.
    Completed,
    Cancelled,
}

/// M3: the line's uuid and its state in a `command_lifecycle` frame; none for any other frame or state.
#[must_use]
pub fn lifecycle(line: &[u8]) -> Option<(String, Life)> {
    // The frame is short, and most others are not.
    let text = std::str::from_utf8(line).ok().filter(|t| t.len() <= LIFECYCLE_MAX && t.contains("\"command_lifecycle\""))?;
    let frame: serde_json::Value = serde_json::from_str(text).ok().filter(|f: &serde_json::Value| f["type"] == "command_lifecycle")?;
    let state = match frame["state"].as_str()? {
        "queued" => Life::Queued,
        "started" => Life::Started,
        "completed" => Life::Completed,
        "cancelled" => Life::Cancelled,
        _ => return None,
    };
    Some((frame["command_uuid"].as_str()?.to_string(), state))
}

/// The longest line that [`lifecycle`] looks into.
const LIFECYCLE_MAX: usize = 4_096;
/// The own lines whose late frames are still known. At most 8 are open at a time.
const OWN_MAX: usize = 64;

/// Why a child frame was hidden from the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Swallowed {
    /// The new child's answer to a replayed request the host already had.
    ReplayResponse,
    /// The new child's first `system/init` after an init was forwarded.
    SecondInit,
    /// The `isReplay` echo of a re-sent user line whose echo the host already saw.
    UserEcho,
    /// M3: about a line or a request of the wrapper's own.
    Own,
}

/// What the pump does with one child frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildVerdict {
    /// Forward the line unchanged.
    Forward,
    /// Forward this line instead (a replayed answer carrying the original request id).
    Rewritten(Bytes),
    /// Do not forward.
    Swallow(Swallowed),
}

/// What the pump does with one host → child line (S10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostVerdict {
    /// Forward it (recorded as before).
    Forward,
    /// Drop it: the host's answer to a CLI request withdrawn at a move (`child_cancelled`); counted.
    Drop,
}

/// What the swallow rules and a move did, for the census and the move's rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DupCounts {
    pub inits_forwarded: u32,
    pub inits_swallowed: u32,
    pub echoes_forwarded: u32,
    pub echoes_swallowed: u32,
    pub answers_swallowed: u32,
    pub lines_resent: u32,
    pub requests_cancelled: u32,
    pub answers_dropped: u32,
}

/// M3: the subtype with which the host, or the wrapper, takes a line back that claude has not begun with.
const CANCEL_SUBTYPE: &str = "cancel_async_message";
/// The subtype of the host request a move's replay sends again ([`HostState::replay_move`]).
pub const INTERRUPT_SUBTYPE: &str = "interrupt";

/// The recorder. `HostState::default()` is generation 1 with nothing recorded.
#[derive(Debug)]
pub struct HostState {
    initialize: Option<Recorded>,
    state: Vec<Recorded>,
    /// V3: the permission mode the CLI named last (its `init` and `status` frames).
    mode: Option<String>,
    /// Host request id → subtype, not yet answered by a child.
    pending: BTreeMap<String, String>,
    outstanding: VecDeque<UserLine>,
    /// Uuids whose `isReplay` echo was forwarded and whose line is still outstanding.
    echoed: BTreeSet<String>,
    /// Every fresh id handed to a child → the original host id it stands for,
    /// `None` when the original was already answered (the answer is swallowed).
    fresh: BTreeMap<String, Option<String>>,
    /// The fresh ids of the open replay window still unanswered.
    window: BTreeSet<String>,
    swallow_init: bool,
    swallow_echo: BTreeSet<String>,
    /// Part B (22 Oct): this generation's resent lines, the fresh uuid each
    /// went out under → its original ([`HostState::replay_move`],
    /// [`HostState::restore_resent`]).
    resent_as: BTreeMap<String, String>,
    gen: u32,
    init_seen_this_gen: bool,
    inits_forwarded: u32,
    /// S10: the CLI's request id → subtype, not yet answered by the host,
    /// withdrawn by the CLI, or (a `can_use_tool`) ended with its turn.
    child_pending: BTreeMap<String, String>,
    /// S10: the CLI's request ids withdrawn toward the host at a move: a late answer is dropped.
    child_cancelled: BTreeSet<String>,
    /// S10: the counts but `inits_forwarded` ([`HostState::counts`]).
    counts: DupCounts,
    /// M3: the uuids of the last own lines, also of those that are off the list; and this generation's own requests
    /// that have no answer.
    own_lines: VecDeque<String>,
    own_requests: BTreeSet<String>,
    /// M3: the host's requests about its lines that have no answer, in their order; and the next place.
    about_lines: Vec<AboutLines>,
    next: u64,
}

impl Default for HostState {
    fn default() -> Self {
        HostState {
            initialize: None,
            state: Vec::new(),
            mode: None,
            pending: BTreeMap::new(),
            outstanding: VecDeque::new(),
            echoed: BTreeSet::new(),
            fresh: BTreeMap::new(),
            window: BTreeSet::new(),
            swallow_init: false,
            swallow_echo: BTreeSet::new(),
            resent_as: BTreeMap::new(),
            gen: 1,
            init_seen_this_gen: false,
            inits_forwarded: 0,
            child_pending: BTreeMap::new(),
            child_cancelled: BTreeSet::new(),
            counts: DupCounts::default(),
            own_lines: VecDeque::new(),
            own_requests: BTreeSet::new(),
            about_lines: Vec::new(),
            next: 0,
        }
    }
}

fn owned(raw: &RawValue) -> Box<RawValue> {
    // A `&RawValue` from the recognisers is valid JSON by construction.
    RawValue::from_string(raw.get().to_string()).unwrap_or_else(|_| RawValue::from_string("null".to_string()).expect("null is JSON"))
}

/// `newer` with its `settings` replaced by `{...older.settings, ...newer.settings}`
/// (top-level keys only; `null` values kept, as the CLI's merge keeps them
/// to delete keys).
fn merge_flag_requests(older: &RawValue, newer: &RawValue) -> Option<Box<RawValue>> {
    let old: serde_json::Value = serde_json::from_str(older.get()).ok()?;
    let mut new: serde_json::Value = serde_json::from_str(newer.get()).ok()?;
    let mut settings = old.get("settings")?.as_object()?.clone();
    for (k, v) in new.get("settings")?.as_object()? {
        settings.insert(k.clone(), v.clone());
    }
    new["settings"] = serde_json::Value::Object(settings);
    RawValue::from_string(serde_json::to_string(&new).ok()?).ok()
}

fn digest(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

impl HostState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one host → child line, and whether the pump forwards it: every
    /// line but the host's answer to a CLI request withdrawn at a move
    /// ([`HostVerdict::Drop`], counted in `answers_dropped`).
    pub fn on_host_frame(&mut self, frame: &HostFrame<'_>, line: &[u8]) -> HostVerdict {
        match frame {
            HostFrame::ControlRequest { request_id, subtype, request } => {
                let sub = subtype.as_deref().unwrap_or("");
                if let Some(id) = request_id {
                    self.pending.insert(id.to_string(), sub.to_string());
                }
                let Some(request) = request else { return HostVerdict::Forward };
                if let (Some(id), INTERRUPT_SUBTYPE | CANCEL_SUBTYPE) = (request_id, sub) {
                    let pending = &self.pending;
                    self.about_lines.retain(|a| pending.contains_key(&a.id));
                    let (interrupt, send_now) = (sub == INTERRUPT_SUBTYPE, claude::is_send_now(frame));
                    self.about_lines.push(AboutLines { id: id.to_string(), at: self.next, request: owned(request), interrupt, send_now, line: claude::message_uuid(request) });
                    self.next += 1;
                }
                let rec = Recorded { subtype: sub.to_string(), request_id: request_id.as_deref().unwrap_or("").to_string(), request: owned(request) };
                if sub == "initialize" {
                    self.initialize = Some(rec);
                } else if sub == CUMULATIVE_SUBTYPE {
                    self.state.push(rec);
                    if self.state.iter().filter(|r| r.subtype == CUMULATIVE_SUBTYPE).count() > MAX_CUMULATIVE {
                        self.fold_oldest_flags();
                    }
                } else if claude::is_state_subtype(sub) {
                    self.state.retain(|r| r.subtype != sub);
                    self.state.push(rec);
                }
            }
            HostFrame::ControlCancel { request_id: Some(id) } => {
                self.pending.remove(id.as_ref());
            }
            HostFrame::User { uuid } => {
                self.outstanding.push_back(UserLine { uuid: uuid.as_deref().map(str::to_string), line: Bytes::copy_from_slice(line), turn_started: false, ours: false, at: self.next });
                self.next += 1;
            }
            HostFrame::ControlResponse { request_id: Some(id) } => {
                if self.child_cancelled.contains(id.as_ref()) {
                    self.counts.answers_dropped += 1;
                    return HostVerdict::Drop;
                }
                self.child_pending.remove(id.as_ref());
            }
            HostFrame::ControlCancel { request_id: None } | HostFrame::ControlResponse { request_id: None } | HostFrame::KeepAlive | HostFrame::Other => {}
        }
        HostVerdict::Forward
    }

    /// The CLI's open requests to the host, by request id: their subtype.
    #[must_use]
    pub fn child_requests(&self) -> &BTreeMap<String, String> {
        &self.child_pending
    }

    /// At a move: one `control_cancel_request` line for the host per open
    /// CLI request (the extension dismisses its prompt); their ids move to
    /// `child_cancelled`, so a late answer is dropped ([`HostVerdict::Drop`]).
    pub fn cancel_child_requests(&mut self) -> Vec<Bytes> {
        let open = std::mem::take(&mut self.child_pending);
        self.counts.requests_cancelled += u32::try_from(open.len()).unwrap_or(u32::MAX);
        open.into_keys()
            .map(|id| {
                let line = claude::control_cancel_line(&id);
                self.child_cancelled.insert(id);
                line
            })
            .collect()
    }

    /// Was `id` withdrawn at a move?
    #[must_use]
    pub fn child_cancelled(&self, id: &str) -> bool {
        self.child_cancelled.contains(id)
    }

    /// What the swallow rules and the moves did so far.
    #[must_use]
    pub fn counts(&self) -> DupCounts {
        DupCounts { inits_forwarded: self.inits_forwarded, ..self.counts }
    }

    /// Fold the two oldest `apply_flag_settings` into one: the older one's
    /// `settings` shallow-merged under the newer one's (nulls kept), at the
    /// newer one's position and id. A request that does not parse is dropped
    /// (it could not be replayed meaningfully either).
    fn fold_oldest_flags(&mut self) {
        let idx: Vec<usize> = self.state.iter().enumerate().filter(|(_, r)| r.subtype == CUMULATIVE_SUBTYPE).map(|(i, _)| i).take(2).collect();
        let [older, newer] = idx[..] else { return };
        match merge_flag_requests(&self.state[older].request, &self.state[newer].request) {
            Some(merged) => self.state[newer].request = merged,
            None => tracing::warn!("an unparseable {CUMULATIVE_SUBTYPE} request was dropped from the replay"),
        }
        self.state.remove(older);
    }

    /// Start a child generation (1 for the first spawn, then 2, 3, …): its
    /// first `system/init` is the one the swallow rule looks at.
    pub fn begin_gen(&mut self, gen: u32) {
        self.gen = gen;
        self.init_seen_this_gen = false;
        self.resent_as.clear();
        self.own_requests.clear();
    }

    /// M3: a line of the wrapper's own is being written to the child. `line`, with the same `uuid`, is what a replay writes.
    pub fn own_line(&mut self, uuid: &str, line: Bytes) {
        self.outstanding.push_back(UserLine { uuid: Some(uuid.to_string()), line, turn_started: false, ours: true, at: self.next });
        self.next += 1;
        self.own_lines.push_back(uuid.to_string());
        if self.own_lines.len() > OWN_MAX {
            self.own_lines.pop_front();
        }
    }

    /// M3: the own line `uuid` is at its end, or was taken back: no replay writes it. Whether it was open.
    pub fn retire_own(&mut self, uuid: &str) -> bool {
        let before = self.outstanding.len();
        self.outstanding.retain(|l| !(l.ours && l.uuid.as_deref() == Some(uuid)));
        self.outstanding.len() < before
    }

    /// M3: a request that changes nothing: claude's answer says that it is awake.
    pub fn own_status(&mut self, id: &str) -> Bytes {
        self.own_request(id, r#"{"subtype":"mcp_status"}"#)
    }

    /// M3: claude is to take back the own line `uuid`, under the uuid that this generation knows it by.
    pub fn own_cancel(&mut self, id: &str, uuid: &str) -> Bytes {
        let known = self.fresh_of(uuid).unwrap_or(uuid);
        let request = format!(r#"{{"subtype":"{CANCEL_SUBTYPE}","message_uuid":{}}}"#, serde_json::json!(known));
        self.own_request(id, &request)
    }

    /// M3: the uuid under which the last move wrote the line `uuid` again.
    fn fresh_of(&self, uuid: &str) -> Option<&str> {
        self.resent_as.iter().find(|(_, original)| *original == uuid).map(|(fresh, _)| fresh.as_str())
    }

    /// M3: the host's `line` as this generation is to read it, when it is a request about a line that a move wrote again: claude
    /// knows that one by its fresh uuid alone, and does nothing for a uuid that it does not know.
    #[must_use]
    pub fn for_child(&self, frame: &HostFrame<'_>, line: &[u8]) -> Option<Bytes> {
        let HostFrame::ControlRequest { subtype: Some(sub), request: Some(request), .. } = frame else { return None };
        if self.resent_as.is_empty() || !matches!(sub.as_ref(), INTERRUPT_SUBTYPE | CANCEL_SUBTYPE) {
            return None;
        }
        let named = claude::message_uuid(request)?;
        claude::swap_json_str(line, &named, self.fresh_of(&named)?, 1)
    }

    fn own_request(&mut self, id: &str, request: &str) -> Bytes {
        self.own_requests.insert(id.to_string());
        Bytes::from(format!(r#"{{"type":"control_request","request_id":{},"request":{request}}}"#, serde_json::json!(id)))
    }

    /// M3: is a line of the host's open? [`HostState::outstanding`] counts the wrapper's own too.
    #[must_use]
    pub fn owner_waits(&self) -> bool {
        self.outstanding.iter().any(|l| !l.ours)
    }

    /// M3: is one of the lines still open that the last move wrote again?
    #[must_use]
    pub fn resent_waits(&self) -> bool {
        self.outstanding.iter().any(|l| l.uuid.as_ref().is_some_and(|uuid| self.resent_as.values().any(|original| original == uuid)))
    }

    fn is_own(&self, uuid: &str) -> bool {
        self.own_lines.iter().any(|own| own == uuid)
    }

    /// Part B (22 Oct): `line` from this generation's CLI with every fresh uuid
    /// a resent line went out under ([`HostState::replay_move`]) put back to its
    /// original, so the echo, the swallow rules, the result that retires the
    /// line and the host all see the host's own uuid; `None` when the line
    /// names none. M3: and without the wrapper's own lines where the answer to
    /// an interrupt lists what waits.
    pub fn restore_resent(&self, line: &[u8]) -> Option<Bytes> {
        let mut out: Option<Bytes> = None;
        for (fresh, original) in &self.resent_as {
            if let Some(b) = claude::swap_json_str(out.as_deref().unwrap_or(line), fresh, original, usize::MAX) {
                out = Some(b);
            }
        }
        self.without_own(out.as_deref().unwrap_or(line)).or(out)
    }

    /// M3: claude's answer to an interrupt names the lines that still wait, and those that it dropped for it. The host knows
    /// nothing of the wrapper's own.
    fn without_own(&self, line: &[u8]) -> Option<Bytes> {
        if self.own_lines.is_empty() || !std::str::from_utf8(line).is_ok_and(|l| l.contains(r#""still_queued""#)) {
            return None;
        }
        let mut answer: serde_json::Value = serde_json::from_slice(line).ok()?;
        let mut found = false;
        for list in ["still_queued", "cancelled"] {
            if let Some(uuids) = answer.pointer_mut(&format!("/response/response/{list}")).and_then(serde_json::Value::as_array_mut) {
                let all = uuids.len();
                uuids.retain(|uuid| !uuid.as_str().is_some_and(|uuid| self.is_own(uuid)));
                found |= uuids.len() < all;
            }
        }
        found.then(|| answer.to_string().into())
    }

    /// M3: claude answered the host's request `id` about its lines. What it took out of its queue for it is open no longer: no
    /// result will name it, and a move would carry out what the owner removed.
    fn taken_back(&mut self, id: &str, line: &[u8]) {
        let Some(at) = self.about_lines.iter().position(|a| a.id == id) else { return };
        let asked = self.about_lines.remove(at);
        let Ok(answer) = serde_json::from_slice::<serde_json::Value>(line) else { return };
        let gone: Vec<&str> = match &answer["response"]["response"]["cancelled"] {
            serde_json::Value::Bool(true) => asked.line.as_deref().into_iter().collect(),
            serde_json::Value::Array(uuids) => uuids.iter().filter_map(serde_json::Value::as_str).collect(),
            _ => return,
        };
        for uuid in gone {
            self.outstanding.retain(|l| l.ours || l.uuid.as_deref() != Some(uuid));
            self.echoed.remove(uuid);
            self.swallow_echo.remove(uuid);
        }
    }

    /// V3: the CLI answered the host's request `id`: was the host still waiting for it? A permission mode the CLI
    /// refused is not replayed.
    fn answered(&mut self, id: &str, refused: bool, line: &[u8]) -> bool {
        self.taken_back(id, line);
        let subtype = self.pending.remove(id);
        if refused && subtype.as_deref() == Some(PERMISSION_MODE_SUBTYPE) {
            self.follow_mode();
        }
        subtype.is_some()
    }

    /// V3: the CLI runs in permission mode `mode`.
    fn mode_named(&mut self, mode: &str) {
        self.mode = Some(mode.to_string());
        self.follow_mode();
    }

    /// V3: record the mode the CLI named last as the one a replay sets (none when it has named none). The host's
    /// last `set_permission_mode` does not always say it: a permission answer's `setMode` and the CLI itself (plan
    /// mode) change the mode too, and a CLI may refuse one or start in another than its argv's (auto mode in a VM
    /// of an older image). While the host waits for the answer to such a request, that request stays.
    fn follow_mode(&mut self) {
        if self.pending.values().any(|subtype| subtype == PERMISSION_MODE_SUBTYPE) {
            return;
        }
        let recorded = self.state.iter().find(|r| r.subtype == PERMISSION_MODE_SUBTYPE);
        let asked = recorded.and_then(|r| serde_json::from_str::<serde_json::Value>(r.request.get()).ok());
        if asked.as_ref().and_then(|r| r["mode"].as_str()) == self.mode.as_deref() {
            return;
        }
        self.state.retain(|r| r.subtype != PERMISSION_MODE_SUBTYPE);
        let Some(mode) = &self.mode else { return };
        // The name is letters only (`wire::claude` takes no other): no JSON escape.
        let Ok(request) = RawValue::from_string(format!(r#"{{"subtype":"{PERMISSION_MODE_SUBTYPE}","mode":"{mode}"}}"#)) else { return };
        self.state.push(Recorded { subtype: PERMISSION_MODE_SUBTYPE.to_string(), request_id: String::new(), request });
    }

    /// Decide one child → host frame (mirror frames, the local oauth answer
    /// and the held resume-miss result are the pump's, never passed here).
    pub fn on_child_frame(&mut self, frame: &ChildFrame<'_>, line: &[u8]) -> ChildVerdict {
        match frame {
            ChildFrame::ControlResponse { request_id: Some(id), subtype } => {
                let id = id.as_ref();
                if self.own_requests.remove(id) {
                    return ChildVerdict::Swallow(Swallowed::Own);
                }
                let refused = subtype.as_deref() == Some("error");
                if let Some(original) = self.fresh.remove(id) {
                    self.window.remove(id);
                    return match original {
                        Some(orig) if self.answered(&orig, refused, line) => match claude::rewrite_response_id(line, id, &orig) {
                            Some(rewritten) => ChildVerdict::Rewritten(rewritten),
                            None => ChildVerdict::Forward,
                        },
                        _ => {
                            self.counts.answers_swallowed += 1;
                            ChildVerdict::Swallow(Swallowed::ReplayResponse)
                        }
                    };
                }
                self.answered(id, refused, line);
                ChildVerdict::Forward
            }
            ChildFrame::ControlRequest { request_id: Some(id), subtype } => {
                self.child_pending.insert(id.to_string(), subtype.as_deref().unwrap_or("").to_string());
                ChildVerdict::Forward
            }
            ChildFrame::ControlCancel { request_id: Some(id) } => {
                self.child_pending.remove(id.as_ref());
                ChildVerdict::Forward
            }
            ChildFrame::ModeChanged { mode } => {
                self.mode_named(mode);
                ChildVerdict::Forward
            }
            ChildFrame::Init { mode, .. } => {
                if let Some(mode) = mode {
                    self.mode_named(mode);
                }
                let first_of_gen = !self.init_seen_this_gen;
                self.init_seen_this_gen = true;
                if first_of_gen && self.gen >= 2 && self.swallow_init {
                    self.swallow_init = false;
                    self.counts.inits_swallowed += 1;
                    return ChildVerdict::Swallow(Swallowed::SecondInit);
                }
                self.inits_forwarded += 1;
                // One init per turn: it starts the oldest outstanding turn not yet started.
                if let Some(l) = self.outstanding.iter_mut().find(|l| !l.turn_started) {
                    l.turn_started = true;
                }
                ChildVerdict::Forward
            }
            ChildFrame::User { uuid: Some(u), is_replay: true } if self.is_own(u) => ChildVerdict::Swallow(Swallowed::Own),
            ChildFrame::Other if !self.own_lines.is_empty() && lifecycle(line).is_some_and(|(uuid, _)| self.is_own(&uuid)) => ChildVerdict::Swallow(Swallowed::Own),
            ChildFrame::User { uuid: Some(u), is_replay: true } => {
                if self.swallow_echo.remove(u.as_ref()) {
                    self.counts.echoes_swallowed += 1;
                    return ChildVerdict::Swallow(Swallowed::UserEcho);
                }
                if self.outstanding.iter().any(|l| l.uuid.as_deref() == Some(u.as_ref())) {
                    self.echoed.insert(u.to_string());
                }
                self.counts.echoes_forwarded += 1;
                ChildVerdict::Forward
            }
            ChildFrame::User { uuid: None, is_replay: true } => {
                self.counts.echoes_forwarded += 1;
                ChildVerdict::Forward
            }
            ChildFrame::Result { user_message_uuid, user_message_uuids, .. } => {
                self.retire(user_message_uuid.as_deref(), user_message_uuids);
                // A result means the new child is serving turns: stop holding host input.
                self.window.clear();
                // Its turn is over: no permission prompt of it is still open.
                self.child_pending.retain(|_, subtype| subtype != "can_use_tool");
                ChildVerdict::Forward
            }
            _ => ChildVerdict::Forward,
        }
    }

    /// Retire acknowledged user lines the way the extension does: the
    /// singular uuid splices everything up to and including it, every uuid of
    /// the plural list is removed, and a result carrying neither retires the
    /// uuid-less lines (they cannot be matched any other way). M3: only the
    /// host's own lines: a wrapper's own is neither retired here nor does its
    /// uuid splice what the host sent before it.
    fn retire(&mut self, single: Option<&str>, plural: &[Cow<'_, str>]) {
        let mut gone: Vec<Option<String>> = Vec::new();
        if let Some(u) = single {
            if let Some(pos) = self.outstanding.iter().position(|l| !l.ours && l.uuid.as_deref() == Some(u)) {
                let later = self.outstanding.split_off(pos + 1);
                let (ours, theirs): (Vec<UserLine>, Vec<UserLine>) = std::mem::take(&mut self.outstanding).into_iter().partition(|l| l.ours);
                gone.extend(theirs.into_iter().map(|l| l.uuid));
                self.outstanding = ours.into_iter().chain(later).collect();
            }
        }
        if !plural.is_empty() {
            let set: BTreeSet<&str> = plural.iter().map(AsRef::as_ref).collect();
            self.outstanding.retain(|l| {
                let hit = !l.ours && l.uuid.as_deref().is_some_and(|u| set.contains(u));
                if hit {
                    gone.push(l.uuid.clone());
                }
                !hit
            });
        }
        if single.is_none() && plural.is_empty() {
            self.outstanding.retain(|l| l.uuid.is_some());
        }
        for u in gone.into_iter().flatten() {
            self.echoed.remove(&u);
            self.swallow_echo.remove(&u);
        }
    }

    /// The lines to write into a freshly spawned child, in order:
    /// `initialize` then the state requests (fresh ids from `fresh_id`), then
    /// every outstanding user line verbatim. Opens the replay window
    /// ([`HostState::replaying`] is true until the child has answered every
    /// fresh id, a `result` arrives, or [`HostState::replay_expired`]).
    /// Call [`HostState::begin_gen`] first and [`HostState::fail_in_flight`] after.
    pub fn replay_lines(&mut self, fresh_id: &mut dyn FnMut() -> String) -> Vec<Bytes> {
        let mut out = Vec::new();
        self.window.clear();
        let requests: Vec<&Recorded> = self.initialize.iter().chain(self.state.iter()).collect();
        for rec in requests {
            let id = fresh_id();
            let original = (!rec.request_id.is_empty() && self.pending.contains_key(&rec.request_id)).then(|| rec.request_id.clone());
            out.push(claude::control_request_line(&id, &rec.request));
            self.fresh.insert(id.clone(), original);
            self.window.insert(id);
        }
        self.swallow_echo = self.outstanding.iter().filter_map(|l| l.uuid.clone()).filter(|u| self.echoed.contains(u)).collect();
        out.extend(self.outstanding.iter().map(|l| l.line.clone()));
        self.counts.lines_resent += u32::try_from(self.outstanding.len()).unwrap_or(u32::MAX);
        self.swallow_init = self.outstanding.front().is_some_and(|l| l.turn_started);
        out
    }

    /// A move's replay (S10 L4): [`HostState::replay_lines`], then each
    /// pending host `interrupt` sent again under a fresh id, in its place among
    /// the lines, so the new CLI ends the re-run turn as interrupted; the new
    /// CLI's answer carries the original id back to the host (as a replayed
    /// request's does).
    /// Call [`HostState::begin_gen`] first and [`HostState::fail_in_flight`] after.
    ///
    /// M3: what claude 2.1.305 and 2.1.358 make of the lines and interrupts that they find at their start (29 Dec): the
    /// host's lines that follow one another share a turn, an agent's has one of its own; an interrupt ends the turn of the
    /// lines before it, and those after it run. A "Send now" ends nothing there: its line shares the turn with the host's
    /// lines before it (agents' messages are off the list then, [`super::messenger::chat::state`]). A Stop that came
    /// before it is put before its line, which would else end with what was stopped.
    pub fn replay_move(&mut self, fresh_id: &mut dyn FnMut() -> String) -> Vec<Bytes> {
        let mut out = self.replay_lines(fresh_id);
        // Part B (22 Oct): claude skips a user line whose uuid its session already holds (`skipDuplicate`: an
        // `isReplay` acknowledgment, no turn), and the moved CLI's transcript holds the interrupted line. Each line
        // resent goes out under a fresh uuid; the new CLI's frames come back under the original (`restore_resent`).
        let start = out.len().saturating_sub(self.outstanding.len());
        for (i, l) in self.outstanding.iter().enumerate() {
            let Some(original) = l.uuid.as_deref() else { continue };
            let fresh = fresh_id();
            if let Some(line) = claude::swap_json_str(&out[start + i], original, &fresh, 1) {
                out[start + i] = line;
                self.resent_as.insert(fresh, original.to_string());
            }
        }
        let lines = out.split_off(start);
        let mut interrupts: Vec<(usize, Bytes)> = Vec::new();
        for (i, a) in self.about_lines.iter().enumerate().filter(|(_, a)| a.interrupt && self.pending.contains_key(&a.id)) {
            let behind = self.outstanding.iter().position(|l| l.at > a.at).unwrap_or(lines.len());
            let sent_now = self.about_lines[i..].iter().filter(|later| later.send_now && !a.send_now && self.pending.contains_key(&later.id));
            let before = sent_now.filter_map(|now| self.outstanding.iter().position(|l| !l.ours && l.uuid.is_some() && l.uuid == now.line)).min();
            let named = a.line.as_deref().and_then(|line| claude::swap_json_str(a.request.get().as_bytes(), line, self.fresh_of(line)?, 1));
            let request = named.and_then(|r| RawValue::from_string(String::from_utf8_lossy(&r).into_owned()).ok()).unwrap_or_else(|| a.request.clone());
            let id = fresh_id();
            interrupts.push((before.map_or(behind, |b| b.min(behind)), claude::control_request_line(&id, &request)));
            self.fresh.insert(id.clone(), Some(a.id.clone()));
            self.window.insert(id);
        }
        for (i, line) in lines.into_iter().map(Some).chain([None]).enumerate() {
            out.extend(interrupts.iter().filter(|(at, _)| *at == i).map(|(_, interrupt)| interrupt.clone()));
            out.extend(line);
        }
        out
    }

    /// Error `control_response`s (to the host) for every pending host request
    /// no replayed request stands for, which the new child will therefore
    /// never answer; they leave `pending`.
    pub fn fail_in_flight(&mut self) -> Vec<Bytes> {
        let covered: BTreeSet<String> = self.fresh.values().flatten().cloned().collect();
        let failed: Vec<String> = self.pending.keys().filter(|id| !covered.contains(*id)).cloned().collect();
        failed
            .into_iter()
            .map(|id| {
                self.pending.remove(&id);
                claude::control_error_line(&id, RESPAWN_ERROR)
            })
            .collect()
    }

    /// The replay deadline passed: stop holding host input, and fail every
    /// original the new child has not answered yet (a late answer is then
    /// swallowed). Returns the error lines for the host.
    pub fn replay_expired(&mut self) -> Vec<Bytes> {
        let mut out = Vec::new();
        for id in std::mem::take(&mut self.window) {
            if let Some(slot) = self.fresh.get_mut(&id) {
                if let Some(orig) = slot.take() {
                    if self.pending.remove(&orig).is_some() {
                        out.push(claude::control_error_line(&orig, REPLAY_TIMEOUT_ERROR));
                    }
                }
            }
        }
        out
    }

    /// Is a replay window open (the pump holds host input meanwhile)?
    #[must_use]
    pub fn replaying(&self) -> bool {
        !self.window.is_empty()
    }

    #[must_use]
    pub fn gen(&self) -> u32 {
        self.gen
    }

    /// How many `system/init` frames were forwarded to the host.
    #[must_use]
    pub fn inits_forwarded(&self) -> u32 {
        self.inits_forwarded
    }

    /// The host's `initialize` request id, once recorded.
    #[must_use]
    pub fn initialize_id(&self) -> Option<&str> {
        self.initialize.as_ref().map(|r| r.request_id.as_str()).filter(|s| !s.is_empty())
    }

    #[must_use]
    pub fn outstanding(&self) -> &VecDeque<UserLine> {
        &self.outstanding
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// S12 (T): the subtype of the host's request `id` while it is pending (no child answered it, the host did
    /// not withdraw it, no respawn failed it): what the pump reads before [`HostState::on_child_frame`] takes it
    /// out (`hoststate.rs:359`). Only the subtype `on_host_frame` recorded; never the request's body.
    #[must_use]
    pub fn pending_subtype(&self, id: &str) -> Option<&str> {
        self.pending.get(id).map(String::as_str)
    }

    /// The recorded requests in replay order (initialize first).
    #[must_use]
    pub fn recorded(&self) -> Vec<&Recorded> {
        self.initialize.iter().chain(self.state.iter()).collect()
    }

    /// What the registry keeps: digests and an allowlisted summary, never a
    /// request body.
    #[must_use]
    pub fn snapshot(&self) -> HostStateSnapshot {
        let mut snap = HostStateSnapshot::default();
        if let Some(init) = &self.initialize {
            snap.initialize_sha256 = Some(digest(init.request.get()));
            snap.initialize_bytes = Some(init.request.get().len() as u64);
        }
        let mut flag_keys: BTreeSet<String> = BTreeSet::new();
        for rec in &self.state {
            let text = rec.request.get();
            snap.recorded.insert(rec.subtype.clone(), format!("sha256:{}:{}", digest(text), text.len()));
            let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { continue };
            let s = |x: &serde_json::Value| x.as_str().map(|t| scrub(t).into_owned());
            match rec.subtype.as_str() {
                PERMISSION_MODE_SUBTYPE => snap.permission_mode = s(&v["mode"]),
                "set_model" => snap.model = s(&v["model"]),
                "set_max_thinking_tokens" => snap.max_thinking_tokens = v["max_thinking_tokens"].as_u64(),
                "mcp_set_servers" => {
                    snap.mcp_server_names = v["servers"].as_object().map(|m| m.keys().map(|k| scrub(k).into_owned()).collect()).unwrap_or_default();
                }
                CUMULATIVE_SUBTYPE => {
                    if let Some(settings) = v["settings"].as_object() {
                        flag_keys.extend(settings.keys().map(|k| scrub(k).into_owned()));
                        if let Some(model) = settings.get("model") {
                            snap.model = s(model);
                        }
                    }
                }
                _ => {}
            }
        }
        snap.flag_keys = flag_keys.into_iter().collect();
        snap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::temp_values::{anthropic_token, echoes, random_part};
    use crate::wire::claude::{classify_child, classify_host};

    fn host(st: &mut HostState, line: &str) {
        st.on_host_frame(&classify_host(line.as_bytes()), line.as_bytes());
    }

    fn child(st: &mut HostState, line: &str) -> ChildVerdict {
        st.on_child_frame(&classify_child(line.as_bytes()), line.as_bytes())
    }

    fn ids() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("fresh-{n}")
        }
    }

    const INIT: &str = r#"{"request_id":"i1","type":"control_request","request":{"subtype":"initialize","hooks":{"PreToolUse":[]}}}"#;
    const PERM: &str = r#"{"request_id":"p1","type":"control_request","request":{"subtype":"set_permission_mode","mode":"acceptEdits"}}"#;
    const FLAGS: &str = r#"{"request_id":"f1","type":"control_request","request":{"subtype":"apply_flag_settings","settings":{"viewMode":"focus"}}}"#;
    const MODEL: &str = r#"{"request_id":"f2","type":"control_request","request":{"subtype":"apply_flag_settings","settings":{"model":"claude-x"}}}"#;
    const USER1: &str = r#"{"type":"user","uuid":"u1","session_id":"","message":{"role":"user","content":"one"}}"#;
    const USER2: &str = r#"{"type":"user","uuid":"u2","session_id":"","message":{"role":"user","content":"two"}}"#;

    fn resp(id: &str) -> String {
        format!(r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"{id}","response":{{}}}}}}"#)
    }

    fn result(uuid: &str) -> String {
        format!(r#"{{"type":"result","subtype":"success","is_error":false,"user_message_uuid":"{uuid}","user_message_uuids":["{uuid}"]}}"#)
    }

    fn texts(lines: &[Bytes]) -> Vec<String> {
        lines.iter().map(|b| String::from_utf8(b.to_vec()).unwrap()).collect()
    }

    #[test]
    fn records_initialize_and_state_in_order_with_last_value_per_set_subtype() {
        let mut st = HostState::new();
        host(&mut st, INIT);
        host(&mut st, PERM);
        host(&mut st, FLAGS);
        host(&mut st, &PERM.replace("p1", "p2").replace("acceptEdits", "plan"));
        host(&mut st, MODEL);
        let rec: Vec<(&str, &str)> = st.recorded().iter().map(|r| (r.subtype.as_str(), r.request_id.as_str())).collect();
        assert_eq!(rec, vec![("initialize", "i1"), ("apply_flag_settings", "f1"), ("set_permission_mode", "p2"), ("apply_flag_settings", "f2")]);
        assert_eq!(st.initialize_id(), Some("i1"));
        assert_eq!(st.pending_len(), 5, "every host request is pending until answered");
    }

    #[test]
    fn non_state_requests_are_pending_but_not_recorded_and_cancel_clears_pending() {
        let mut st = HostState::new();
        host(&mut st, r#"{"request_id":"x1","type":"control_request","request":{"subtype":"interrupt"}}"#);
        host(&mut st, r#"{"request_id":"x2","type":"control_request","request":{"subtype":"update_settings","scope":"localSettings"}}"#);
        assert!(st.recorded().is_empty());
        assert_eq!(st.pending_len(), 2);
        host(&mut st, r#"{"type":"control_cancel_request","request_id":"x1"}"#);
        assert_eq!(st.pending_len(), 1);
        assert_eq!(child(&mut st, &resp("x2")), ChildVerdict::Forward);
        assert_eq!(st.pending_len(), 0);
    }

    #[test]
    fn outstanding_user_lines_are_retired_like_the_extension_does() {
        let mut st = HostState::new();
        host(&mut st, USER1);
        host(&mut st, USER2);
        host(&mut st, r#"{"type":"user","message":{}}"#);
        assert_eq!(st.outstanding().len(), 3);
        // The singular uuid splices everything up to and including it.
        assert_eq!(child(&mut st, r#"{"type":"result","user_message_uuid":"u2"}"#), ChildVerdict::Forward);
        assert_eq!(st.outstanding().len(), 1, "u1 and u2 retired");
        // A result with neither field retires the uuid-less lines.
        child(&mut st, r#"{"type":"result","subtype":"success"}"#);
        assert!(st.outstanding().is_empty());
        // The plural list removes its members wherever they are.
        host(&mut st, USER1);
        host(&mut st, USER2);
        child(&mut st, r#"{"type":"result","user_message_uuids":["u2"]}"#);
        assert_eq!(st.outstanding().iter().map(|l| l.uuid.clone().unwrap()).collect::<Vec<_>>(), vec!["u1"]);
    }

    #[test]
    fn respawn_after_death_before_answering_rewrites_the_initialize_answer() {
        let mut st = HostState::new();
        host(&mut st, INIT);
        host(&mut st, PERM);
        host(&mut st, MODEL);
        host(&mut st, USER1);
        // Generation 1 died without answering anything.
        st.begin_gen(2);
        let mut fresh = ids();
        let lines = texts(&st.replay_lines(&mut fresh));
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains(r#""request_id":"fresh-1""#) && lines[0].contains(r#""subtype":"initialize","hooks":{"PreToolUse":[]}"#), "{}", lines[0]);
        assert!(lines[1].contains("fresh-2") && lines[1].contains("acceptEdits"));
        assert!(lines[2].contains("fresh-3") && lines[2].contains("claude-x"));
        assert_eq!(lines[3], USER1, "user lines are re-sent verbatim");
        assert!(st.replaying());
        assert!(st.fail_in_flight().is_empty(), "every pending original is covered by a replay");
        // The new child's answers carry the original ids.
        match child(&mut st, &resp("fresh-1")) {
            ChildVerdict::Rewritten(b) => assert_eq!(String::from_utf8(b.to_vec()).unwrap(), resp("i1")),
            other => panic!("{other:?}"),
        }
        assert!(matches!(child(&mut st, &resp("fresh-2")), ChildVerdict::Rewritten(_)));
        assert!(st.replaying());
        assert!(matches!(child(&mut st, &resp("fresh-3")), ChildVerdict::Rewritten(_)));
        assert!(!st.replaying(), "every fresh id answered: the window closes");
        assert_eq!(st.pending_len(), 0);
        // No init was ever forwarded: the new child's init passes, and so does its echo.
        assert_eq!(child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#), ChildVerdict::Forward);
        assert_eq!(child(&mut st, r#"{"type":"user","uuid":"u1","isReplay":true}"#), ChildVerdict::Forward, "the host never saw an echo for u1");
    }

    #[test]
    fn respawn_after_a_live_session_swallows_what_the_host_already_saw() {
        let mut st = HostState::new();
        host(&mut st, INIT);
        assert_eq!(child(&mut st, &resp("i1")), ChildVerdict::Forward);
        host(&mut st, USER1);
        // Headless CLIs emit the init of a turn after its user input.
        assert_eq!(child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#), ChildVerdict::Forward);
        assert!(st.outstanding()[0].turn_started);
        assert_eq!(child(&mut st, r#"{"type":"user","uuid":"u1","isReplay":true}"#), ChildVerdict::Forward);
        // A second, in-flight request that the new child will not replay.
        host(&mut st, r#"{"request_id":"m1","type":"control_request","request":{"subtype":"mcp_message","server_name":"x"}}"#);
        st.begin_gen(2);
        let lines = texts(&st.replay_lines(&mut ids()));
        assert_eq!(lines.len(), 2, "initialize + the outstanding user line");
        let failed = texts(&st.fail_in_flight());
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains(r#""request_id":"m1""#) && failed[0].contains(RESPAWN_ERROR), "{}", failed[0]);
        assert_eq!(child(&mut st, &resp("fresh-1")), ChildVerdict::Swallow(Swallowed::ReplayResponse));
        assert_eq!(child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#), ChildVerdict::Swallow(Swallowed::SecondInit));
        assert_eq!(child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#), ChildVerdict::Forward, "only the first init of the new child");
        assert_eq!(child(&mut st, r#"{"type":"user","uuid":"u1","isReplay":true}"#), ChildVerdict::Swallow(Swallowed::UserEcho));
        assert_eq!(child(&mut st, r#"{"type":"user","uuid":"u1","isReplay":true}"#), ChildVerdict::Forward, "swallowed exactly once");
        assert_eq!(child(&mut st, &result("u1")), ChildVerdict::Forward);
        assert!(st.outstanding().is_empty());
    }

    #[test]
    fn a_re_sent_turn_that_never_started_gets_its_init() {
        let mut st = HostState::new();
        host(&mut st, INIT);
        child(&mut st, &resp("i1"));
        host(&mut st, USER1);
        child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#);
        child(&mut st, &result("u1"));
        // The next line was sent but the child died before its turn started.
        host(&mut st, USER2);
        assert!(!st.outstanding()[0].turn_started);
        st.begin_gen(2);
        st.replay_lines(&mut ids());
        assert_eq!(child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#), ChildVerdict::Forward, "the webview never saw this turn start");
    }

    #[test]
    fn every_outstanding_line_is_re_sent_in_send_order() {
        let mut st = HostState::new();
        host(&mut st, INIT);
        host(&mut st, USER1);
        host(&mut st, r#"{"type":"keep_alive"}"#);
        host(&mut st, USER2);
        st.begin_gen(2);
        let lines = texts(&st.replay_lines(&mut ids()));
        assert_eq!(lines[1..], [USER1.to_string(), USER2.to_string()], "both lines, in send order, verbatim");
    }

    #[test]
    fn with_nothing_re_sent_the_new_childs_first_init_starts_a_new_turn_and_passes() {
        let mut st = HostState::new();
        host(&mut st, INIT);
        child(&mut st, &resp("i1"));
        host(&mut st, USER1);
        child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#);
        child(&mut st, &result("u1"));
        st.begin_gen(2);
        st.replay_lines(&mut ids());
        assert_eq!(child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#), ChildVerdict::Forward, "the next turn's init");
    }

    #[test]
    fn inits_of_the_first_generation_always_pass() {
        let mut st = HostState::new();
        for _ in 0..3 {
            assert_eq!(child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#), ChildVerdict::Forward);
        }
        assert_eq!(st.inits_forwarded(), 3);
    }

    #[test]
    fn replay_expiry_fails_unanswered_originals_and_swallows_late_answers() {
        let mut st = HostState::new();
        host(&mut st, INIT);
        st.begin_gen(2);
        st.replay_lines(&mut ids());
        let errs = texts(&st.replay_expired());
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains(r#""request_id":"i1""#) && errs[0].contains(REPLAY_TIMEOUT_ERROR));
        assert!(!st.replaying());
        assert_eq!(child(&mut st, &resp("fresh-1")), ChildVerdict::Swallow(Swallowed::ReplayResponse), "a late answer is hidden");
    }

    #[test]
    fn a_result_closes_the_window_and_nothing_to_replay_opens_none() {
        let mut st = HostState::new();
        st.begin_gen(2);
        assert!(st.replay_lines(&mut ids()).is_empty());
        assert!(!st.replaying());
        host(&mut st, INIT);
        st.begin_gen(3);
        st.replay_lines(&mut ids());
        assert!(st.replaying());
        child(&mut st, r#"{"type":"result","subtype":"success"}"#);
        assert!(!st.replaying());
    }

    #[test]
    fn apply_flag_settings_fold_beyond_the_cap_without_changing_the_merged_state() {
        let mut st = HostState::new();
        host(&mut st, r#"{"request_id":"a0","type":"control_request","request":{"subtype":"apply_flag_settings","settings":{"model":"m1","viewMode":"focus"}}}"#);
        host(&mut st, r#"{"request_id":"a1","type":"control_request","request":{"subtype":"apply_flag_settings","settings":{"viewMode":null,"effortLevel":"high"}}}"#);
        for i in 2..MAX_CUMULATIVE + 2 {
            host(&mut st, &FLAGS.replace("f1", &format!("a{i}")).replace("focus", &format!("v{i}")));
        }
        let rec = st.recorded();
        assert_eq!(rec.len(), MAX_CUMULATIVE, "two entries were folded into one");
        assert_eq!(rec[0].request_id, "a2", "the fold sits at the newer entry's place with its id");
        let v: serde_json::Value = serde_json::from_str(rec[0].request.get()).unwrap();
        assert_eq!(v["settings"]["model"], "m1", "keys only the oldest set survive");
        assert_eq!(v["settings"]["effortLevel"], "high");
        assert_eq!(v["settings"]["viewMode"], "v2", "the newest value wins");
        assert_eq!(v["subtype"], "apply_flag_settings");
        // A null that deletes a key survives a fold.
        let folded = merge_flag_requests(
            &RawValue::from_string(r#"{"subtype":"apply_flag_settings","settings":{"a":1}}"#.into()).unwrap(),
            &RawValue::from_string(r#"{"subtype":"apply_flag_settings","settings":{"a":null,"b":2}}"#.into()).unwrap(),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(folded.get()).unwrap();
        assert!(v["settings"]["a"].is_null() && v["settings"].as_object().unwrap().contains_key("a"));
        assert_eq!(v["settings"]["b"], 2);
    }

    #[test]
    fn snapshot_keeps_digests_and_a_summary_never_bodies() {
        let mut st = HostState::new();
        let secret = anthropic_token("oat01", 24);
        let servers = format!(r#"{{"request_id":"s1","type":"control_request","request":{{"subtype":"mcp_set_servers","servers":{{"github":{{"type":"stdio","command":"x","env":{{"OPENAI_API_KEY":"{secret}"}}}}}}}}}}"#);
        host(&mut st, INIT);
        host(&mut st, PERM);
        host(&mut st, &servers);
        host(&mut st, FLAGS);
        host(&mut st, MODEL);
        host(&mut st, r#"{"request_id":"t1","type":"control_request","request":{"subtype":"set_max_thinking_tokens","max_thinking_tokens":8000,"thinking_display":null}}"#);
        let snap = st.snapshot();
        assert_eq!(snap.permission_mode.as_deref(), Some("acceptEdits"));
        assert_eq!(snap.model.as_deref(), Some("claude-x"));
        assert_eq!(snap.max_thinking_tokens, Some(8000));
        assert_eq!(snap.mcp_server_names, vec!["github"]);
        assert_eq!(snap.flag_keys, vec!["model", "viewMode"]);
        assert!(snap.initialize_sha256.as_deref().is_some_and(|h| h.len() == 64));
        assert!(snap.recorded["mcp_set_servers"].starts_with("sha256:"));
        let toml = toml::to_string(&snap).unwrap();
        assert!(!echoes(&toml, random_part(&secret)) && !toml.contains("OPENAI_API_KEY") && !toml.contains("command"), "{toml}");
    }

    #[test]
    fn replayed_state_requests_are_byte_identical_to_the_recorded_ones() {
        let mut st = HostState::new();
        let odd = r#"{"request_id":"f9","type":"control_request","request":{"subtype":"apply_flag_settings","settings":{"z":1,"a":2.50,"s":"x\"y"}}}"#;
        host(&mut st, odd);
        st.begin_gen(2);
        let lines = texts(&st.replay_lines(&mut ids()));
        assert!(lines[0].ends_with(r#""request":{"subtype":"apply_flag_settings","settings":{"z":1,"a":2.50,"s":"x\"y"}}}"#), "{}", lines[0]);
    }

    /// S12 (T, §T1.3): a host request's subtype is readable while it is pending, until the child's answer
    /// takes it out, the host withdraws it or a respawn fails it; an unknown id has none; neither request
    /// (a `generate_session_title`'s `description` is the user's prompt) is recorded.
    #[test]
    fn pending_subtype_follows_a_host_request_to_its_end() {
        let mut st = HostState::new();
        host(&mut st, r#"{"type":"control_request","request_id":"g1","request":{"subtype":"generate_session_title","description":"Harbour prompt words","persist":true}}"#);
        host(&mut st, r#"{"type":"control_request","request_id":"r2","request":{"subtype":"rename_session","title":"Harbour-s12 named"}}"#);
        assert_eq!((st.pending_subtype("g1"), st.pending_subtype("r2")), (Some("generate_session_title"), Some("rename_session")));
        assert_eq!(child(&mut st, &resp("g1")), ChildVerdict::Forward);
        assert_eq!((st.pending_subtype("g1"), st.pending_subtype("r2")), (None, Some("rename_session")), "the answer took g1 out");
        host(&mut st, r#"{"type":"control_cancel_request","request_id":"r2"}"#);
        assert_eq!(st.pending_subtype("r2"), None, "withdrawn by the host");
        host(&mut st, r#"{"type":"control_request","request_id":"g3","request":{"subtype":"generate_session_title","description":"more words"}}"#);
        assert_eq!(st.pending_subtype("g3"), Some("generate_session_title"));
        assert_eq!(st.fail_in_flight().len(), 1, "a respawn fails it");
        assert_eq!(st.pending_subtype("g3"), None);
        assert_eq!(st.pending_subtype("nobody"), None);
        assert!(st.recorded().is_empty(), "no body kept: {:?}", st.recorded());
        assert!(!format!("{:?}", st.snapshot()).contains("Harbour prompt words"));
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod p0_tests {
    use super::*;
    use crate::wire::claude::{classify_child, classify_host};

    fn host(st: &mut HostState, line: &str) -> HostVerdict {
        st.on_host_frame(&classify_host(line.as_bytes()), line.as_bytes())
    }

    fn child(st: &mut HostState, line: &str) -> ChildVerdict {
        st.on_child_frame(&classify_child(line.as_bytes()), line.as_bytes())
    }

    fn ids() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("fresh-{n}")
        }
    }

    fn ask(id: &str, subtype: &str) -> String {
        format!(r#"{{"type":"control_request","request_id":"{id}","request":{{"subtype":"{subtype}"}}}}"#)
    }

    fn answer(id: &str) -> String {
        format!(r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"{id}","response":{{}}}}}}"#)
    }

    const INIT: &str = r#"{"request_id":"i1","type":"control_request","request":{"subtype":"initialize","hooks":{}}}"#;
    const USER1: &str = r#"{"type":"user","uuid":"u1","session_id":"","message":{"role":"user","content":"one"}}"#;
    const RESULT1: &str = r#"{"type":"result","subtype":"success","is_error":false,"user_message_uuid":"u1","user_message_uuids":["u1"]}"#;

    fn texts(lines: &[Bytes]) -> Vec<String> {
        lines.iter().map(|b| String::from_utf8(b.to_vec()).unwrap()).collect()
    }

    /// The CLI's requests to the host are open from the CLI's
    /// `control_request` until the host's answer, the CLI's own
    /// `control_cancel_request`, or, for a `can_use_tool`, the turn's
    /// `result`, as the extension keeps them; one without an id is not kept.
    #[test]
    fn child_requests_open_and_close_like_the_extensions() {
        let mut st = HostState::new();
        assert!(st.child_requests().is_empty());
        for (id, sub) in [("perm-1", "can_use_tool"), ("hook-1", "hook_callback"), ("mcp-1", "mcp_message"), ("perm-2", "can_use_tool")] {
            assert_eq!(child(&mut st, &ask(id, sub)), ChildVerdict::Forward);
        }
        child(&mut st, r#"{"type":"control_request","request":{"subtype":"can_use_tool"}}"#);
        assert_eq!(st.child_requests().iter().map(|(i, s)| (i.as_str(), s.as_str())).collect::<Vec<_>>(), [("hook-1", "hook_callback"), ("mcp-1", "mcp_message"), ("perm-1", "can_use_tool"), ("perm-2", "can_use_tool")]);
        assert_eq!(host(&mut st, &answer("hook-1")), HostVerdict::Forward);
        assert!(!st.child_requests().contains_key("hook-1"), "the host answered it");
        assert_eq!(child(&mut st, r#"{"type":"control_cancel_request","request_id":"mcp-1"}"#), ChildVerdict::Forward);
        assert!(!st.child_requests().contains_key("mcp-1"), "the CLI withdrew it");
        child(&mut st, &ask("hook-2", "hook_callback"));
        child(&mut st, RESULT1);
        assert_eq!(st.child_requests().keys().map(String::as_str).collect::<Vec<_>>(), ["hook-2"], "a result ends its turn's permission prompts only");
        assert_eq!(host(&mut st, &answer("nobody")), HostVerdict::Forward, "an answer to no open request still goes");
        assert_eq!(host(&mut st, r#"{"type":"keep_alive"}"#), HostVerdict::Forward);
        assert_eq!(st.pending_len(), 0, "the CLI's requests are no host requests");
    }

    /// At a move the open CLI requests are withdrawn toward the host, one
    /// `control_cancel_request` each; the host's late answer to one is
    /// dropped and counted, never forwarded to the new CLI, which asks again
    /// under a new id; an answer to that new id goes.
    #[test]
    fn a_cancelled_requests_late_answer_is_dropped() {
        let mut st = HostState::new();
        child(&mut st, &ask("perm-1", "can_use_tool"));
        child(&mut st, &ask("hook-1", "hook_callback"));
        let lines = texts(&st.cancel_child_requests());
        assert_eq!(lines.len(), 2, "{lines:?}");
        for (line, id) in lines.iter().zip(["hook-1", "perm-1"]) {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!((v["type"].as_str(), v["request_id"].as_str()), (Some("control_cancel_request"), Some(id)), "{line}");
        }
        assert!(st.child_requests().is_empty() && st.child_cancelled("perm-1") && st.child_cancelled("hook-1") && !st.child_cancelled("perm-2"));
        assert_eq!(host(&mut st, &answer("perm-1")), HostVerdict::Drop, "a late answer to a withdrawn prompt");
        child(&mut st, &ask("perm-2", "can_use_tool"));
        assert_eq!(host(&mut st, &answer("perm-2")), HostVerdict::Forward, "the re-run's own prompt");
        assert!(st.cancel_child_requests().is_empty(), "nothing open: nothing to withdraw");
        let c = st.counts();
        assert_eq!((c.requests_cancelled, c.answers_dropped), (2, 1));
    }

    /// The counts follow the swallow rules: an init forwarded or swallowed
    /// (the new CLI's first, its turn already started), an echo forwarded or
    /// swallowed (once seen by the host), a replayed answer swallowed, every
    /// outstanding line re-sent.
    #[test]
    fn the_counts_follow_the_swallow_rules() {
        let mut st = HostState::new();
        assert_eq!(st.counts(), DupCounts::default());
        host(&mut st, INIT);
        child(&mut st, &answer("i1"));
        host(&mut st, USER1);
        child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#);
        child(&mut st, r#"{"type":"user","uuid":"u1","isReplay":true}"#);
        child(&mut st, r#"{"type":"user","isReplay":true}"#);
        st.begin_gen(2);
        let lines = st.replay_lines(&mut ids());
        assert_eq!(lines.len(), 2, "initialize, then the outstanding line");
        assert_eq!(child(&mut st, &answer("fresh-1")), ChildVerdict::Swallow(Swallowed::ReplayResponse));
        assert_eq!(child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#), ChildVerdict::Swallow(Swallowed::SecondInit));
        assert_eq!(child(&mut st, r#"{"type":"user","uuid":"u1","isReplay":true}"#), ChildVerdict::Swallow(Swallowed::UserEcho));
        child(&mut st, RESULT1);
        child(&mut st, r#"{"type":"system","subtype":"init","session_id":"s"}"#);
        assert_eq!(
            st.counts(),
            DupCounts { inits_forwarded: 2, inits_swallowed: 1, echoes_forwarded: 2, echoes_swallowed: 1, answers_swallowed: 1, lines_resent: 1, requests_cancelled: 0, answers_dropped: 0 }
        );
        assert_eq!(st.counts().inits_forwarded, st.inits_forwarded());
    }

    /// A move's replay is `replay_lines`' (initialize, the state, the
    /// outstanding lines), then the pending host `interrupt` under a fresh
    /// id, last; it is no request `fail_in_flight` fails, and the new CLI's
    /// answer to it carries the host's id back. Another pending request is
    /// failed as before.
    #[test]
    fn a_moves_replay_sends_a_pending_interrupt_last() {
        let mut st = HostState::new();
        host(&mut st, INIT);
        child(&mut st, &answer("i1"));
        host(&mut st, USER1);
        host(&mut st, &ask("int-9", "interrupt"));
        host(&mut st, &ask("mcp-7", "mcp_message"));
        st.begin_gen(2);
        let lines = texts(&st.replay_move(&mut ids()));
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].contains(r#""request_id":"fresh-1""#) && lines[0].contains("initialize"), "{}", lines[0]);
        // Part B: the line goes out under a fresh uuid (claude skips one its session holds), its frames come back under its own.
        assert_eq!(lines[1], USER1.replace(r#""uuid":"u1""#, r#""uuid":"fresh-2""#), "the line sent again, its uuid fresh");
        assert_eq!(lines[2], r#"{"type":"control_request","request_id":"fresh-3","request":{"subtype":"interrupt"}}"#, "the interrupt last, under a fresh id");
        let back = st.restore_resent(br#"{"type":"result","user_message_uuid":"fresh-2","user_message_uuids":["fresh-2"]}"#).expect("the fresh uuid named");
        assert_eq!(&back[..], br#"{"type":"result","user_message_uuid":"u1","user_message_uuids":["u1"]}"#);
        assert!(st.restore_resent(br#"{"type":"result","user_message_uuid":"u9"}"#).is_none(), "a line naming none is left as it is");
        let failed = texts(&st.fail_in_flight());
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].contains(r#""request_id":"mcp-7""#), "{}", failed[0]);
        match child(&mut st, &answer("fresh-3")) {
            ChildVerdict::Rewritten(b) => assert_eq!(String::from_utf8(b.to_vec()).unwrap(), answer("int-9")),
            other => panic!("the interrupt's answer carries the host's id: {other:?}"),
        }
        assert_eq!(st.pending_len(), 0);
        assert_eq!(st.counts().lines_resent, 1);
        // Nothing pending: a move's replay is replay_lines' alone.
        let mut quiet = HostState::new();
        host(&mut quiet, INIT);
        child(&mut quiet, &answer("i1"));
        quiet.begin_gen(2);
        assert_eq!(texts(&quiet.replay_move(&mut ids())).len(), 1, "initialize alone");
    }

    fn set_mode(id: &str, mode: &str) -> String {
        format!(r#"{{"type":"control_request","request_id":"{id}","request":{{"subtype":"set_permission_mode","mode":"{mode}"}}}}"#)
    }

    /// The CLI's answer to a mode it does not take (2.1.358, in a VM whose managed settings turn auto mode off).
    fn refused(id: &str) -> String {
        format!(r#"{{"type":"control_response","response":{{"subtype":"error","request_id":"{id}","error":"Cannot set permission mode to auto: auto mode disabled by settings","error_code":"auto_mode_settings"}}}}"#)
    }

    /// The CLI's frame after a change of mode, whatever changed it.
    fn status(mode: &str) -> String {
        format!(r#"{{"type":"system","subtype":"status","status":null,"permissionMode":"{mode}","session_id":"s"}}"#)
    }

    fn init_in(mode: &str) -> String {
        format!(r#"{{"type":"system","subtype":"init","session_id":"s","permissionMode":"{mode}"}}"#)
    }

    /// The modes a move's replay sets on the new CLI, in order.
    fn replayed_modes(st: &mut HostState) -> Vec<String> {
        st.begin_gen(st.gen() + 1);
        let lines = st.replay_move(&mut ids());
        let sent: Vec<serde_json::Value> = lines.iter().map(|l| serde_json::from_slice(l).unwrap()).collect();
        sent.iter().filter(|v| v["request"]["subtype"] == "set_permission_mode").map(|v| v["request"]["mode"].as_str().unwrap().to_string()).collect()
    }

    /// The mode a replay sets is the one the CLI named last, not the last one the host asked for: it changes without
    /// a `set_permission_mode` too, by a permission answer that carries `setMode` ("Yes, and manually approve edits"
    /// on a plan) and by the CLI's own plan mode. A chat Cursor started in auto mode by its argv alone is one more.
    #[test]
    fn a_replay_sets_the_mode_the_cli_named_last() {
        let answer_plan = r#"{"type":"control_response","response":{"subtype":"success","request_id":"perm-1","response":{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"default","destination":"session"}]}}}"#;
        for asked in [true, false] {
            let mut st = HostState::new();
            host(&mut st, INIT);
            child(&mut st, &answer("i1"));
            if asked {
                host(&mut st, &set_mode("p1", "auto"));
                child(&mut st, &answer("p1"));
                assert_eq!(child(&mut st, &status("auto")), ChildVerdict::Forward);
            }
            host(&mut st, USER1);
            assert_eq!(child(&mut st, &init_in("auto")), ChildVerdict::Forward);
            assert_eq!(child(&mut st, &status("plan")), ChildVerdict::Forward);
            assert_eq!(st.snapshot().permission_mode.as_deref(), Some("plan"), "asked {asked}: the CLI's own plan mode");
            child(&mut st, &ask("perm-1", "can_use_tool"));
            host(&mut st, answer_plan);
            assert_eq!(child(&mut st, &status("default")), ChildVerdict::Forward);
            assert_eq!(st.snapshot().permission_mode.as_deref(), Some("default"), "asked {asked}");
            assert_eq!(replayed_modes(&mut st), ["default"], "asked {asked}: once, and never auto again");
        }
        // A status frame that names no mode, and a turn in the mode the host set, leave the host's own request.
        let mut st = HostState::new();
        host(&mut st, &set_mode("p1", "auto"));
        child(&mut st, &answer("p1"));
        for line in [&status("auto"), r#"{"type":"system","subtype":"status","status":"requesting"}"#, &init_in("auto")] {
            assert_eq!(child(&mut st, line), ChildVerdict::Forward);
        }
        assert_eq!(st.recorded().iter().map(|r| r.request_id.as_str()).collect::<Vec<_>>(), ["p1"]);
        assert_eq!(replayed_modes(&mut st), ["auto"], "auto mode stays with the chat at a move");
    }

    /// A mode the CLI refused is never sent to the next one, which might take it (auto mode, from a VM of an older
    /// image to a new one): the mode in force before it is, or none when the CLI has named none yet. The same for a
    /// CLI that does not take its argv's or a replay's mode: its `init` names the one it runs in.
    #[test]
    fn a_mode_the_cli_refused_is_not_replayed() {
        let mut st = HostState::new();
        host(&mut st, &set_mode("p1", "auto"));
        assert_eq!(child(&mut st, &refused("p1")), ChildVerdict::Forward, "the host is told");
        assert_eq!(st.snapshot().permission_mode, None);
        assert_eq!(replayed_modes(&mut st), Vec::<String>::new(), "refused before any turn");

        let mut st = HostState::new();
        host(&mut st, &set_mode("p1", "acceptEdits"));
        child(&mut st, &answer("p1"));
        child(&mut st, &status("acceptEdits"));
        host(&mut st, &set_mode("p2", "auto"));
        child(&mut st, &refused("p2"));
        assert_eq!(replayed_modes(&mut st), ["acceptEdits"], "the mode before the refusal");

        // The first CLI died before its answer; the next one refuses the replayed request.
        let mut st = HostState::new();
        host(&mut st, &set_mode("p1", "auto"));
        assert_eq!(replayed_modes(&mut st), ["auto"]);
        assert!(matches!(child(&mut st, &refused("fresh-1")), ChildVerdict::Rewritten(_)));
        assert_eq!(replayed_modes(&mut st), Vec::<String>::new());

        // From a VM that allows auto mode to one that does not: its answer is swallowed, its next init says default.
        let mut st = HostState::new();
        host(&mut st, &set_mode("p1", "auto"));
        child(&mut st, &answer("p1"));
        child(&mut st, &status("auto"));
        assert_eq!(replayed_modes(&mut st), ["auto"]);
        assert_eq!(child(&mut st, &refused("fresh-1")), ChildVerdict::Swallow(Swallowed::ReplayResponse));
        child(&mut st, &init_in("default"));
        assert_eq!(replayed_modes(&mut st), ["default"]);
    }

    /// The host's own switch wins while the CLI has not answered it, whatever mode a frame on its way still names.
    #[test]
    fn an_unanswered_switch_is_replayed_as_the_host_asked() {
        let mut st = HostState::new();
        child(&mut st, &init_in("auto"));
        host(&mut st, &set_mode("p1", "default"));
        child(&mut st, &status("auto"));
        assert_eq!(st.snapshot().permission_mode.as_deref(), Some("default"));
        assert_eq!(replayed_modes(&mut st), ["default"]);
        assert!(st.fail_in_flight().is_empty(), "the replay stands for it");
        assert!(matches!(child(&mut st, &answer("fresh-1")), ChildVerdict::Rewritten(_)), "the host gets its answer");
    }
}

/// M3: the wrapper's own lines and requests beside the host's.
#[cfg(test)]
mod own_tests {
    use super::*;
    use crate::bridge::park::{verdict, Verdict};
    use crate::wire::claude::{classify_child, classify_host};
    use serde_json::{json, Value};

    fn owner(st: &mut HostState, uuid: &str) {
        let line = json!({"type": "user", "uuid": uuid, "message": {"role": "user", "content": "x"}}).to_string();
        st.on_host_frame(&classify_host(line.as_bytes()), line.as_bytes());
    }

    fn agent(st: &mut HostState, uuid: &str) {
        st.own_line(uuid, json!({"type": "user", "uuid": uuid, "isSynthetic": true}).to_string().into());
    }

    fn child(st: &mut HostState, frame: &Value) -> ChildVerdict {
        let line = Bytes::from(frame.to_string());
        let line = st.restore_resent(&line).unwrap_or(line);
        st.on_child_frame(&classify_child(&line), &line)
    }

    fn life(uuid: &str, state: &str) -> Value {
        json!({"type": "command_lifecycle", "command_uuid": uuid, "state": state})
    }

    fn echo(uuid: &str) -> Value {
        json!({"type": "user", "uuid": uuid, "isReplay": true})
    }

    fn result(uuids: &[&str]) -> Value {
        json!({"type": "result", "subtype": "success", "user_message_uuid": uuids.last(), "user_message_uuids": uuids})
    }

    fn open(st: &HostState) -> Vec<&str> {
        st.outstanding().iter().filter_map(|l| l.uuid.as_deref()).collect()
    }

    const OWN: ChildVerdict = ChildVerdict::Swallow(Swallowed::Own);

    /// Whoever a result names, and in whatever order the lines were sent.
    #[test]
    fn a_result_retires_the_hosts_lines_and_only_retire_own_the_wrappers() {
        let mut st = HostState::new();
        for uuid in ["o1", "o2", "o3"] {
            agent(&mut st, &uuid.replace('o', "a"));
            owner(&mut st, uuid);
        }
        assert_eq!(child(&mut st, &result(&["a3"])), ChildVerdict::Forward);
        assert_eq!(open(&st), ["a1", "o1", "a2", "o2", "a3", "o3"], "an agent's uuid says nothing of the host's lines");
        child(&mut st, &result(&["a1", "o2"]));
        assert_eq!(open(&st), ["a1", "a2", "a3", "o3"], "o2 takes o1 with it, as ever, and nothing of the wrapper's");
        child(&mut st, &json!({"type": "result", "user_message_uuids": ["a2", "o3"]}));
        assert_eq!(open(&st), ["a1", "a2", "a3"]);
        assert!(!st.owner_waits() && verdict(&st) == Verdict::Busy, "work is open all the same");
        child(&mut st, &json!({"type": "result"}));
        assert!(st.retire_own("a2") && !st.retire_own("a2") && !st.retire_own("o1"));
        assert_eq!(open(&st), ["a1", "a3"]);
        owner(&mut st, "o4");
        assert!(!st.retire_own("o4") && st.owner_waits());
        assert!(st.retire_own("a1") && st.retire_own("a3"));
        child(&mut st, &result(&["o4"]));
        assert_eq!(verdict(&st), Verdict::Idle);
    }

    #[test]
    fn the_extension_sees_no_frame_about_a_line_that_it_did_not_write() {
        let mut st = HostState::new();
        assert_eq!(child(&mut st, &life("a1", "queued")), ChildVerdict::Forward, "without a line of its own every frame goes on");
        owner(&mut st, "o1");
        agent(&mut st, "a1");
        for state in ["queued", "started", "completed", "cancelled"] {
            assert_eq!((child(&mut st, &life("a1", state)), child(&mut st, &life("o1", state))), (OWN, ChildVerdict::Forward), "{state}");
        }
        let before = st.counts();
        assert_eq!(child(&mut st, &echo("a1")), OWN);
        assert_eq!(st.counts(), before, "the counts are of the host's lines");
        assert_eq!(child(&mut st, &echo("o1")), ChildVerdict::Forward);
        assert_eq!(child(&mut st, &json!({"type": "stream_event", "text": "a1"})), ChildVerdict::Forward);
        // `completed` comes after the result, when the line is off the list; the last 64 are known.
        st.retire_own("a1");
        assert_eq!(child(&mut st, &life("a1", "completed")), OWN);
        for n in 0..OWN_MAX {
            agent(&mut st, &format!("b{n}"));
        }
        assert_eq!((child(&mut st, &life("a1", "completed")), child(&mut st, &life("b0", "completed"))), (ChildVerdict::Forward, OWN));
    }

    #[test]
    fn a_move_writes_an_own_line_again_under_a_new_uuid_and_its_frames_come_back_under_the_first() {
        let mut st = HostState::new();
        owner(&mut st, "o1");
        agent(&mut st, "a1");
        child(&mut st, &json!({"type": "system", "subtype": "init"}));
        child(&mut st, &echo("a1"));
        st.begin_gen(2);
        let mut n = 0;
        let lines = st.replay_move(&mut || {
            n += 1;
            format!("n{n}")
        });
        let sent: Vec<Value> = lines.iter().map(|l| serde_json::from_slice(l).unwrap()).collect();
        assert_eq!((sent[0]["uuid"].as_str(), sent[1]["uuid"].as_str(), &sent[1]["isSynthetic"]), (Some("n1"), Some("n2"), &json!(true)), "in the order they were sent");
        assert_eq!(st.counts().lines_resent, 2);
        owner(&mut st, "o2");
        assert_eq!((child(&mut st, &life("n2", "started")), child(&mut st, &echo("n2"))), (OWN, OWN));
        // What claude is asked to take back it knows by its new name.
        let cancel: Value = serde_json::from_slice(&st.own_cancel("c1", "a1")).unwrap();
        assert_eq!(cancel, json!({"type": "control_request", "request_id": "c1", "request": {"subtype": "cancel_async_message", "message_uuid": "n2"}}));
        child(&mut st, &result(&["n1"]));
        assert_eq!(open(&st), ["a1", "o2"]);
        assert!(st.resent_waits() && st.retire_own("a1"));
        assert!(!st.resent_waits(), "o2 came after the move");
        child(&mut st, &result(&["o2"]));
        st.begin_gen(3);
        assert!(st.replay_move(&mut || unreachable!("nothing is open")).is_empty());
    }

    fn put(st: &mut HostState, line: &Value) -> Option<Value> {
        let line = line.to_string();
        let frame = classify_host(line.as_bytes());
        st.on_host_frame(&frame, line.as_bytes());
        st.for_child(&frame, line.as_bytes()).map(|l| serde_json::from_slice(&l).unwrap())
    }

    fn stop(id: &str) -> Value {
        json!({"type": "control_request", "request_id": id, "request": {"subtype": "interrupt"}})
    }

    fn about(id: &str, subtype: &str, line: &str) -> Value {
        let mut ask = json!({"type": "control_request", "request_id": id, "request": {"subtype": subtype, "message_uuid": line}});
        if subtype == "interrupt" {
            ask["request"]["send_now"] = json!(true);
        }
        ask
    }

    fn answer(id: &str, response: Value) -> Value {
        json!({"type": "control_response", "response": {"subtype": "success", "request_id": id, "response": response}})
    }

    /// A move to generation `gen`: what the new Claude reads, a line as its uuid, a Stop as `stop`, a "Send now" with its line. The
    /// uuids and ids are `<gen>-1`, `<gen>-2` and so on.
    fn moved(st: &mut HostState, gen: u32) -> Vec<String> {
        st.begin_gen(gen);
        let mut n = 0;
        let lines = st.replay_move(&mut || {
            n += 1;
            format!("{gen}-{n}")
        });
        let word = |v: Value| match (v["uuid"].as_str(), v["request"]["message_uuid"].as_str()) {
            (Some(uuid), _) => uuid.to_string(),
            (_, Some(line)) => format!("now {line}"),
            _ => "stop".into(),
        };
        lines.iter().map(|l| word(serde_json::from_slice(l).unwrap())).collect()
    }

    /// "Send now" is pressed and the VM is lost before Claude answers: the new one hears it as what it was, for the same line,
    /// however often that happens.
    #[test]
    fn a_move_repeats_send_now_for_the_line_that_it_names() {
        let mut st = HostState::new();
        owner(&mut st, "o1");
        owner(&mut st, "o2");
        put(&mut st, &about("answered", "interrupt", "o1"));
        child(&mut st, &answer("answered", json!({"send_now": "stopped", "still_queued": []})));
        put(&mut st, &about("open", "interrupt", "o2"));
        assert_eq!(moved(&mut st, 2), ["2-1", "2-2", "now 2-2"]);
        assert!(st.fail_in_flight().is_empty());
        assert_eq!(moved(&mut st, 3), ["3-1", "3-2", "now 3-2"]);
        // Its line has ended meanwhile: Claude finds nothing that waits, and ends nothing.
        child(&mut st, &result(&["3-2"]));
        assert_eq!(moved(&mut st, 4), ["now o2"]);
        assert_eq!(put(&mut st, &about("later", "interrupt", "o2")), None, "it is no line of this generation");
    }

    /// Everything a move writes again keeps its place: the Stop ends what was written before it, and what the owner wrote after it
    /// runs. A line on which he pressed "Send now" after the Stop runs too.
    #[test]
    fn a_stop_ends_only_what_was_written_before_it() {
        let mut st = HostState::new();
        owner(&mut st, "o1");
        put(&mut st, &stop("s1"));
        owner(&mut st, "o2");
        agent(&mut st, "a1");
        assert_eq!(moved(&mut st, 2), ["2-1", "stop", "2-2", "2-3"]);
        assert_eq!(moved(&mut st, 3), ["3-1", "stop", "3-2", "3-3"], "again");
        put(&mut st, &stop("s2"));
        assert_eq!(moved(&mut st, 4), ["4-1", "stop", "4-2", "4-3", "stop"]);
        let mut st = HostState::new();
        owner(&mut st, "o1");
        owner(&mut st, "o2");
        put(&mut st, &stop("s1"));
        put(&mut st, &about("n1", "interrupt", "o2"));
        owner(&mut st, "o3");
        assert_eq!(moved(&mut st, 2), ["2-1", "stop", "2-2", "now 2-2", "2-3"]);
        // The Stop is the owner's last word.
        let mut st = HostState::new();
        owner(&mut st, "o1");
        put(&mut st, &about("n1", "interrupt", "o1"));
        put(&mut st, &stop("s1"));
        assert_eq!(moved(&mut st, 2), ["2-1", "now 2-1", "stop"]);
        // Cursor waits for this one no longer.
        put(&mut st, &json!({"type": "control_cancel_request", "request_id": "s1"}));
        assert_eq!(moved(&mut st, 3), ["3-1", "now 3-1"]);
    }

    /// Cursor knows a line by the uuid that it gave it. Claude in the new VM knows it by another one.
    #[test]
    fn a_request_about_a_line_that_a_move_wrote_again_reaches_it() {
        let mut st = HostState::new();
        owner(&mut st, "o1");
        assert_eq!(put(&mut st, &about("n1", "interrupt", "o1")), None, "as it is, before any move");
        child(&mut st, &answer("n1", json!({"send_now": "nothing_waiting"})));
        moved(&mut st, 2);
        owner(&mut st, "o2");
        assert_eq!(put(&mut st, &about("n2", "interrupt", "o1")), Some(about("n2", "interrupt", "2-1")));
        assert_eq!(put(&mut st, &about("c1", "cancel_async_message", "o1")), Some(about("c1", "cancel_async_message", "2-1")));
        assert_eq!(put(&mut st, &about("c2", "cancel_async_message", "o2")), None, "a line of this generation");
        assert_eq!(put(&mut st, &stop("s1")), None);
        assert_eq!(put(&mut st, &about("x", "mcp_message", "o1")), None);
    }

    /// The owner removes a line that waits: no result will ever name it, and a move carries it out no more.
    #[test]
    fn a_line_that_the_owner_removed_is_open_no_longer() {
        let mut st = HostState::new();
        for uuid in ["o1", "o2", "o3", "o4"] {
            owner(&mut st, uuid);
        }
        let open = |st: &HostState| st.outstanding().iter().filter_map(|l| l.uuid.clone()).collect::<Vec<_>>();
        put(&mut st, &about("c1", "cancel_async_message", "o1"));
        child(&mut st, &answer("c1", json!({"cancelled": false})));
        assert_eq!(open(&st), ["o1", "o2", "o3", "o4"], "Claude had it already");
        // 2.1.305 does not name the line in its answer, 2.1.358 does.
        put(&mut st, &about("c2", "cancel_async_message", "o2"));
        assert_eq!(child(&mut st, &answer("c2", json!({"cancelled": true}))), ChildVerdict::Forward);
        assert_eq!(moved(&mut st, 2), ["2-1", "2-2", "2-3"]);
        put(&mut st, &about("c3", "cancel_async_message", "o3"));
        let said = answer("c3", json!({"cancelled": true, "message_uuid": "2-2"}));
        child(&mut st, &said);
        assert_eq!(open(&st), ["o1", "o4"]);
        put(&mut st, &stop("s1"));
        child(&mut st, &answer("s1", json!({"still_queued": [], "cancelled": ["2-3"]})));
        assert_eq!(open(&st), ["o1"], "a Stop that dropped what waited");
    }

    /// Cursor presses Stop or "Send now" and Claude says what waits: an agent's line is no line that Cursor knows.
    #[test]
    fn the_answer_to_an_interrupt_names_no_own_line() {
        let answer = |lists: Value| json!({"type": "control_response", "response": {"subtype": "success", "request_id": "now", "response": lists}}).to_string();
        let mut st = HostState::new();
        owner(&mut st, "o1");
        assert_eq!(st.restore_resent(answer(json!({"still_queued": ["o1"]})).as_bytes()), None, "no line of its own");
        agent(&mut st, "a1");
        for (said, passed) in [
            (json!({"send_now": "stopped", "still_queued": ["a1", "o1"]}), json!({"send_now": "stopped", "still_queued": ["o1"]})),
            (json!({"still_queued": ["a1"]}), json!({"still_queued": []})),
            (json!({"cancelled": ["o1", "a1"], "still_queued": []}), json!({"cancelled": ["o1"], "still_queued": []})),
        ] {
            assert_eq!(st.restore_resent(answer(said).as_bytes()).as_deref(), Some(answer(passed).as_bytes()));
        }
        for same in [answer(json!({"still_queued": ["o1"]})), answer(json!({"cancelled": true})), json!({"type": "assistant", "message": "\"still_queued\" a1"}).to_string()] {
            assert_eq!(st.restore_resent(same.as_bytes()), None, "{same}");
        }
        // After a move Claude knows it by another name, and one that has ended stays unknown to the host.
        st.begin_gen(2);
        let mut n = 0;
        st.replay_move(&mut || {
            n += 1;
            format!("n{n}")
        });
        assert_eq!(st.restore_resent(answer(json!({"still_queued": ["n1", "n2"]})).as_bytes()).as_deref(), Some(answer(json!({"still_queued": ["o1"]})).as_bytes()));
        assert!(st.retire_own("a1"));
        assert_eq!(st.restore_resent(answer(json!({"still_queued": ["n2", "o3"]})).as_bytes()).as_deref(), Some(answer(json!({"still_queued": ["o3"]})).as_bytes()));
    }

    /// The first init of a new process belongs to the first line, whoever wrote it.
    #[test]
    fn the_init_of_a_turn_is_counted_the_same_for_an_agents_line() {
        for (seen, verdict) in [(true, ChildVerdict::Swallow(Swallowed::SecondInit)), (false, ChildVerdict::Forward)] {
            let mut st = HostState::new();
            agent(&mut st, "a1");
            let init = json!({"type": "system", "subtype": "init"});
            if seen {
                assert_eq!(child(&mut st, &init), ChildVerdict::Forward);
            }
            st.begin_gen(2);
            st.replay_move(&mut || "n".into());
            assert_eq!(child(&mut st, &init), verdict);
        }
    }

    #[test]
    fn an_own_request_is_none_of_the_hosts() {
        let mut st = HostState::new();
        let status: Value = serde_json::from_slice(&st.own_status("s1")).unwrap();
        assert_eq!(status, json!({"type": "control_request", "request_id": "s1", "request": {"subtype": "mcp_status"}}));
        st.own_cancel("c1", "a1");
        assert_eq!((verdict(&st), st.pending_len()), (Verdict::Idle, 0), "it keeps no VM awake");
        let answer = |id: &str| json!({"type": "control_response", "response": {"subtype": "success", "request_id": id, "response": {}}});
        assert_eq!((child(&mut st, &answer("s1")), child(&mut st, &answer("h1"))), (OWN, ChildVerdict::Forward));
        assert_eq!(child(&mut st, &answer("s1")), ChildVerdict::Forward, "once");
        // A new process has no such question, and nothing of it is asked again.
        st.begin_gen(2);
        assert!(st.replay_move(&mut || "n".into()).is_empty() && st.fail_in_flight().is_empty());
        assert_eq!(child(&mut st, &answer("c1")), ChildVerdict::Forward);
    }
}
