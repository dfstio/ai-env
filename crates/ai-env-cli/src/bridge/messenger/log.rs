//! `ai-env messenger log [--name NAME]… [--since 1h] [--follow] [--json]`: the relay's log of the messenger, read from
//! CloudWatch as ops, the oldest entry first.
//!
//! What agents wrote never reaches the terminal as it is: a character that would move the cursor, change a colour, end the
//! line or turn the text around is shown as `\uXXXX` ([`inert`]), and a line that is longer than the terminal is wide goes on
//! further in ([`rows`]), so no text passes as a line of this command.
use super::aws::{Aws, Event, Fault, Logs};
use super::{agent_name, stack};
use crate::bridge::relay::cli::{note, runtime};
use crate::bridge::signals::Stops;
use crate::bridge::title::inert;
use crate::errors::{CliError, Result};
use crate::wire::time::{parse_rfc3339, unix_now_ms};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::io::Write as _;
use std::time::Duration;

const WHAT: &str = "messenger log";
/// The messenger's log group; `infra/policies.ts` has the same.
pub(super) const GROUP: &str = "/ai-env/messenger";
/// How often `--follow` asks.
const EVERY: Duration = Duration::from_secs(3);
/// An entry can come so much later than its time: 2 minutes, and some more.
const LATE_MS: u64 = 180_000;
/// What AWS calls a key that it does not take, or no more.
const REFUSED: [&str; 4] = ["UnrecognizedClientException", "ExpiredTokenException", "InvalidClientTokenId", "AccessDeniedException"];
/// So much of a text is shown.
const TEXT_MAX: usize = 200;
/// Where the further rows of a long line begin: behind its time.
const INDENT: usize = 21;

/// `ai-env messenger log`.
pub(super) fn cmd_log(names: &[String], since: u64, follow: bool, json: bool) -> Result<()> {
    for name in names {
        agent_name(WHAT, name)?;
    }
    let (ctx, _) = stack(WHAT)?;
    let logs = Logs { aws: Aws::of(WHAT, &*ctx.operator(WHAT)?)? };
    let mut out = |line: &str| {
        // In a JSON object no text can end the string that it stands in, so it is left whole.
        let broken = columns().filter(|_| !json).map(|width| rows(line, width));
        writeln!(std::io::stdout().lock(), "{}", broken.as_deref().unwrap_or(line))
    };
    let mut reader = Reader { logs, names, json, from: unix_now_ms().saturating_sub(since * 1_000), seen: Seen::default(), out: &mut out };
    runtime()?.block_on(async {
        reader.read().await.map_err(reader_failed)?;
        if !follow {
            return Ok(());
        }
        note("messenger log: it goes on with what happens now, until Ctrl-C");
        let mut stops = Stops::take()?;
        tokio::select! {
            stop = stops.next() => {
                note(&format!("messenger log: ended by {}", stop.name()));
                Ok(())
            }
            ended = reader.follow(EVERY, &note) => ended,
        }
    })
}

/// Why a reading ended.
#[derive(Debug)]
enum Ended {
    Fault(Fault),
    Out(std::io::Error),
}

fn reader_failed(ended: Ended) -> CliError {
    match ended {
        Ended::Fault(fault) => CliError::Aws(format!("{WHAT}: CloudWatch did not answer: {}", fault.text)),
        Ended::Out(e) => e.into(),
    }
}

/// The entries that came already, by the hash of their line, which holds the relay's own time: CloudWatch can have one twice,
/// also at two times, and each question asks again for what could have come late.
#[derive(Default)]
pub(super) struct Seen(HashSet<[u8; 32]>);

impl Seen {
    /// Whether `event` is new.
    pub(super) fn is_new(&mut self, event: &Event) -> bool {
        self.0.insert(Sha256::digest(&event.line).into())
    }
}

/// The time that the relay gave a line, unix seconds.
pub(super) fn time_of(line: &Value) -> Option<u64> {
    line["ts"].as_str().and_then(parse_rfc3339)?.try_into().ok()
}

/// When the relay wrote an entry, unix milliseconds. CloudWatch's own time is the one at which the server's log program read
/// it, minutes later if that one stood still, and counts only for a line that names none.
pub(super) fn written(event: &Event, entry: &Value) -> u64 {
    time_of(entry).map_or(event.at, |at| at * 1_000)
}

struct Reader<'a> {
    logs: Logs,
    /// Whose entries are shown; empty for all.
    names: &'a [String],
    json: bool,
    /// From this time on, unix milliseconds.
    from: u64,
    seen: Seen,
    out: &'a mut dyn FnMut(&str) -> std::io::Result<()>,
}

impl Reader<'_> {
    /// Shows every entry from `from` on that was not shown before. `from` goes along with the pages, so that after a lost
    /// answer nothing is asked twice: what is older than the newest entry by more than [`LATE_MS`] does not come any more.
    async fn read(&mut self) -> std::result::Result<(), Ended> {
        let ask = json!({"logGroupName": GROUP, "startTime": self.from});
        let Reader { logs, names, json, from, seen, out } = self;
        let mut failed = None;
        let mut newest = *from;
        let read = logs.each(ask, |events| {
            for event in events {
                if !seen.is_new(&event) {
                    continue;
                }
                newest = newest.max(event.at);
                let entry = serde_json::from_str::<Value>(&event.line).unwrap_or(Value::Null);
                if !names.is_empty() && !names.iter().any(|name| concerns(&entry, name)) {
                    continue;
                }
                // JSON's own form of such a character inside a text is the same `\uXXXX`.
                let line = if *json { inert(&event.line).into_owned() } else { shown(&event, &entry) };
                if let Err(e) = out(&line) {
                    failed = Some(e);
                    return false;
                }
            }
            // An entry of a time to come, by this Mac's clock, says nothing of what can still come.
            *from = (*from).max(newest.min(unix_now_ms()).saturating_sub(LATE_MS));
            true
        });
        let read = read.await;
        if let Some(e) = failed {
            return Err(Ended::Out(e));
        }
        read.map_err(Ended::Fault)
    }

    /// Reads again every so often. It ends when AWS refuses the key, and says so; any other fault is said once, and the next
    /// answer makes up for it.
    async fn follow(&mut self, every: Duration, note: &dyn Fn(&str)) -> Result<()> {
        let mut is_lost = false;
        loop {
            tokio::time::sleep(every).await;
            match self.read().await {
                Ok(()) if is_lost => {
                    note("messenger log: CloudWatch answers again, nothing was missed");
                    is_lost = false;
                }
                Ok(()) => {}
                Err(Ended::Fault(fault)) if REFUSED.contains(&fault.kind.as_str()) => return Err(CliError::AuthUnavailable(format!("{WHAT}: ended, because AWS takes the key no more: {}", fault.text))),
                Err(Ended::Fault(fault)) => {
                    if !is_lost {
                        note(&format!("messenger log: CloudWatch does not answer now ({}); it is asked again every {} s", fault.text, EVERY.as_secs()));
                    }
                    is_lost = true;
                }
                Err(out) => return Err(reader_failed(out)),
            }
        }
    }
}

/// Whether an entry has to do with `name`.
fn concerns(entry: &Value, name: &str) -> bool {
    let to = &entry["to"];
    ["from", "name"].iter().any(|field| entry[*field] == name) || to == name || to.as_array().is_some_and(|all| all.iter().any(|to| to["name"] == name))
}

/// An entry as one line: its own time, by this Mac's clock, what happened, who, the numbers, and the text's beginning last.
fn shown(event: &Event, entry: &Value) -> String {
    let text = |field: &str| inert(entry[field].as_str().unwrap_or("?")).into_owned();
    let number = |field: &str| entry[field].as_u64().map_or_else(|| "?".to_string(), |n| n.to_string());
    let since = |field: &str| entry[field].as_u64().map_or_else(|| "?".to_string(), |at| local(at.saturating_mul(1_000)));
    let what = match entry["ev"].as_str() {
        Some("message") => {
            let to: Vec<String> = entry["to"].as_array().into_iter().flatten().map(|to| format!("{} #{}", inert(to["name"].as_str().unwrap_or("?")), to["number"].as_u64().unwrap_or(0))).collect();
            let files = entry["files"].as_array().map_or(0, Vec::len);
            let files = if files == 0 { String::new() } else { format!(", {files} file(s)") };
            format!("message   {} #{} -> {}  {}, {} bytes{files}: {}", text("from"), number("number"), to.join(", "), text("kind"), number("size"), beginning(entry["text"].as_str().unwrap_or_default()))
        }
        Some("step") => format!("step      {} #{}: {}", text("name"), number("number"), text("state")),
        Some("fetched") => format!("fetched   {} #{}: file {}", text("name"), number("number"), number("file")),
        Some("transfer") => {
            let what = if entry["upload"].is_null() { format!("#{}: file {}", number("number"), number("file")) } else { format!("upload {}:", text("upload")) };
            format!("transfer  {} {what} {}, {} bytes in {} ms, {}", text("name"), text("way"), number("bytes"), number("ms"), text("end"))
        }
        Some("refused") => format!("refused   {}: {}, {} time(s)", text("name"), text("code"), number("count")),
        Some("paused") => format!("paused    {} -> {} until {}", text("from"), text("to"), since("until")),
        Some(ev @ ("blocked" | "released")) => format!("{ev:<9} {}, since {}", text("name"), since("at")),
        Some("started") => "started   the relay's messenger".to_string(),
        Some("stopped") => "stopped   the relay's messenger".to_string(),
        Some("switched_on") => format!("switch    on since {}", since("at")),
        Some("switched_off") => format!("switch    off since {}", since("at")),
        _ => format!("?         {}", beginning(&event.line)),
    };
    format!("{}  {what}", local(written(event, entry)))
}

/// The first characters of a text, in one line.
fn beginning(text: &str) -> String {
    let end = text.char_indices().nth(TEXT_MAX).map_or(text.len(), |(at, _)| at);
    format!("{}{}", inert(&text[..end]), if end < text.len() { "…" } else { "" })
}

/// `line` broken here at the terminal's width, and not by the terminal: each further row is set in, so that a text which fills
/// a row with spaces cannot have its rest stand where an entry begins.
fn rows(line: &str, width: usize) -> String {
    let (mut rows, mut column) = (String::with_capacity(line.len()), 0);
    for c in line.chars() {
        // No character takes more than two columns, and those of ASCII one.
        let wide = if c.is_ascii() { 1 } else { 2 };
        if column + wide > width {
            rows.push('\n');
            rows.extend(std::iter::repeat_n(' ', INDENT));
            column = INDENT;
        }
        rows.push(c);
        column += wide;
    }
    rows
}

/// How wide the terminal is that stdout is. None when it is none, does not say it, or has no place behind [`INDENT`].
fn columns() -> Option<usize> {
    // SAFETY: TIOCGWINSZ fills a `winsize`, which lives here; zeros are a value of it.
    let (answer, size) = unsafe {
        let mut size: libc::winsize = std::mem::zeroed();
        (libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut size), size)
    };
    (answer == 0).then_some(usize::from(size.ws_col)).filter(|width| *width > INDENT + 1)
}

/// A time of unix milliseconds in this Mac's time zone, to the second.
fn local(ms: u64) -> String {
    let secs = libc::time_t::try_from(ms / 1_000).unwrap_or(0);
    // SAFETY: `localtime_r` reads the time and fills the struct, both of which live here; zeros are a value of it.
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        libc::localtime_r(&raw const secs, &raw mut t);
        t
    };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.tm_year + 1_900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec)
}

#[cfg(test)]
mod tests {
    use super::super::aws::TRIES;
    use super::super::stand_in_aws::{Cloud, Copies};
    use super::super::stand_in::server::{assert_signed, Answer};
    use super::*;
    use crate::wire::time::unix_now;
    use ai_env_messenger::wire::State;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A log of `lead` and `vm-1`, and of `vm-2` who has nothing to do with them, that began at `at`.
    fn copies(at: u64) -> Copies {
        let mut copies = Copies::default();
        let id = copies.message(at, ("lead", 1), &[("vm-1", 7)], "the plan", &[b"one"]);
        copies.step(&id, "vm-1", 7, State::WaitingOwner, at + 5);
        copies.fetched(&id, "vm-1", 7, 1, at + 6);
        copies.line(at + 8, "refused", json!({"name": "vm-2", "code": "paused", "count": 3}));
        copies.line(at + 9, "paused", json!({"from": "vm-2", "to": "lead", "until": at + 3_600}));
        copies
    }

    /// What is shown of `cloud`'s log since `from`, unix seconds.
    async fn shown_of(cloud: &Cloud, names: &[&str], json: bool, from: u64) -> (std::result::Result<(), Ended>, Vec<String>) {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut lines = Vec::new();
        let mut out = |line: &str| {
            lines.push(line.to_string());
            Ok(())
        };
        let ended = Reader { logs: cloud.logs(), names: &names, json, from: from * 1_000, seen: Seen::default(), out: &mut out }.read().await;
        (ended, lines)
    }

    #[tokio::test]
    async fn every_entry_is_one_line_the_oldest_first_and_each_once() {
        let at = unix_now() - 1_000;
        let mut copies = copies(at);
        for (ev, rest) in [("blocked", json!({"name": "vm-2", "at": at})), ("released", json!({"name": "vm-2", "at": at})), ("switched_off", json!({"at": at})), ("switched_on", json!({"at": at})), ("stopped", json!({"at": at})), ("started", json!({"at": at})), ("transfer", json!({"way": "in", "name": "vm-2", "upload": "u-1", "bytes": 5, "ms": 20, "end": "cut"})), ("transfer", json!({"way": "out", "name": "vm-2", "id": "m-1", "number": 7, "file": 1, "bytes": 6, "ms": 30, "end": "done"})), ("moved", json!({"to": "the moon"}))] {
            copies.line(at + 20, ev, rest);
        }
        // CloudWatch holds two of them twice, and not in the order of their time.
        let twice = [copies.log[1].clone(), copies.log[0].clone()];
        copies.log.extend(twice);
        let cloud = Cloud::with(copies.clone()).await;
        let (ended, lines) = shown_of(&cloud, &[], false, at).await;
        assert!(ended.is_ok());
        let t = |s: u64| local((at + s) * 1_000);
        let wanted = [
            format!("{}  message   lead #1 -> vm-1 #7  text, 8 bytes, 1 file(s): the plan", t(0)),
            format!("{}  step      vm-1 #7: waiting_owner", t(5)),
            format!("{}  fetched   vm-1 #7: file 1", t(7)),
            format!("{}  refused   vm-2: paused, 3 time(s)", t(8)),
            format!("{}  paused    vm-2 -> lead until {}", t(9), t(3_600)),
            format!("{}  blocked   vm-2, since {}", t(20), t(0)),
            format!("{}  released  vm-2, since {}", t(20), t(0)),
            format!("{}  switch    off since {}", t(20), t(0)),
            format!("{}  switch    on since {}", t(20), t(0)),
            format!("{}  stopped   the relay's messenger", t(20)),
            format!("{}  started   the relay's messenger", t(20)),
            format!("{}  transfer  vm-2 upload u-1: in, 5 bytes in 20 ms, cut", t(20)),
            format!("{}  transfer  vm-2 #7: file 1 out, 6 bytes in 30 ms, done", t(20)),
        ];
        assert_eq!(lines[..13], wanted);
        assert!(lines.len() == 14 && lines[13].starts_with(&format!("{}  ?         {{", t(20))) && lines[13].contains("the moon"), "what this ai-env does not know, as it is: {}", lines[13]);
        let asked = cloud.logs.asked();
        assert_eq!(asked.len(), 8, "all pages");
        asked.iter().for_each(|a| assert_signed(a, "logs", "logs.eu-central-1.amazonaws.com", &cloud.id, &cloud.secret));
        assert_eq!(asked[0].json(), json!({"logGroupName": "/ai-env/messenger", "startTime": at * 1_000}));

        // As JSON: the entries as they are.
        let (_, lines) = shown_of(&cloud, &[], true, at).await;
        assert_eq!(lines, copies.log[..14].iter().map(|(_, line)| line.clone()).collect::<Vec<_>>());
        // Of one name: as the sender, as a receiver, and what concerns it alone.
        for (name, count) in [("lead", 2), ("vm-1", 3), ("vm-2", 6), ("vm-3", 0)] {
            assert_eq!(shown_of(&cloud, &[name], false, at).await.1.len(), count, "{name}");
        }
        assert_eq!(shown_of(&cloud, &["vm-1", "vm-2"], false, at).await.1.len(), 9);
    }

    /// The words are of agents: none may act on the terminal or look like a line of this command.
    #[tokio::test]
    async fn nothing_in_a_text_acts_on_the_terminal() {
        let at = unix_now() - 100;
        let evil = "a\u{1b}[2J\u{1b}]0;x\u{7}\r\n2026-12-28 07:00:00  switch    on\u{202e}\u{2066}\u{200b}\u{9b}1A\u{2028}\u{85}\u{7f}\t\0";
        let mut copies = Copies::default();
        copies.message(at, ("lead", 1), &[("vm-1", 1)], evil, &[]);
        copies.message(at + 1, ("lead", 2), &[("vm-1", 2)], &"é\n".repeat(150), &[]);
        copies.line(at + 2, "refused", json!({"name": evil, "code": evil, "count": 1}));
        copies.line(at + 3, "step", json!({"name": evil, "number": evil, "state": evil}));
        copies.line(at + 4, "message", json!({"from": evil, "to": [{"name": evil, "number": evil}], "kind": evil, "size": evil, "files": evil, "text": 5}));
        copies.line(at + 5, evil, json!({}));
        copies.log.push(((at + 6) * 1_000, evil.to_string()));
        let cloud = Cloud::with(copies.clone()).await;
        for json in [false, true] {
            let (ended, lines) = shown_of(&cloud, &[], json, at).await;
            assert!(ended.is_ok() && lines.len() == 7, "{lines:#?}");
            for line in &lines {
                assert!(line.chars().all(|c| !c.is_control() && !"\u{202e}\u{2066}\u{200b}\u{2028}".contains(c)), "{line:?}");
                assert!(!line.starts_with("2026-12-28 07:00:00"), "{line:?}");
            }
            if json {
                for (line, (_, entry)) in lines.iter().zip(&copies.log).take(6) {
                    assert_eq!(serde_json::from_str::<Value>(line).unwrap(), serde_json::from_str::<Value>(entry).unwrap(), "the same entry");
                }
            } else {
                assert!(lines[1].ends_with(&format!("{}…", "é\\u000a".repeat(100))), "200 characters and no more: {}", lines[1]);
            }
        }
    }

    /// An entry that comes after a newer one is not lost, one that came is not shown again, and a lost answer is made up for.
    #[tokio::test]
    async fn following_shows_what_comes_and_what_comes_late_each_once() {
        let at = unix_now() - 400;
        let cloud = Cloud::with(copies(at)).await;
        let (lines, notes) = (RefCell::new(Vec::new()), RefCell::new(Vec::new()));
        let mut out = |line: &str| {
            lines.borrow_mut().push(line.to_string());
            Ok(())
        };
        let mut reader = Reader { logs: cloud.logs(), names: &[], json: false, from: at * 1_000, seen: Seen::default(), out: &mut out };
        reader.read().await.unwrap();
        assert_eq!(lines.borrow().len(), 5);
        let note = |text: &str| notes.borrow_mut().push(text.to_string());
        let count = Arc::new(AtomicUsize::new(0));
        let follow = reader.follow(Duration::from_millis(20), &note);
        let world = async {
            let wait = async |n: usize| {
                while lines.borrow().len() < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            cloud.copies.lock().unwrap().line(at + 300, "refused", json!({"name": "new", "code": "paused", "count": 1}));
            wait(6).await;
            // Its time is 2 minutes older than the newest entry's.
            cloud.copies.lock().unwrap().line(at + 180, "refused", json!({"name": "late", "code": "paused", "count": 1}));
            wait(7).await;
            // CloudWatch is away for longer than one question tries.
            cloud.odd({
                let count = count.clone();
                move |_, _| (count.fetch_add(1, Ordering::SeqCst) <= TRIES as usize).then(|| Answer::Raw(Vec::new()))
            });
            cloud.copies.lock().unwrap().line(at + 301, "refused", json!({"name": "after", "code": "paused", "count": 1}));
            wait(8).await;
            while notes.borrow().len() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The key ends.
            cloud.odd(|_, _| Some(Answer::Whole(400, Vec::new(), b"{\"__type\": \"UnrecognizedClientException\", \"message\": \"The security token included in the request is invalid.\"}".to_vec())));
        };
        let (ended, ()) = tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(follow, world) }).await.unwrap();
        let ended = ended.unwrap_err();
        assert_eq!(ended.exit_code(), 5);
        assert!(ended.to_string().starts_with("messenger log: ended, because AWS takes the key no more: HTTP 400 UnrecognizedClientException"), "{ended}");
        let shown: Vec<bool> = lines.borrow()[5..].iter().zip(["new", "late", "after"]).map(|(line, name)| line.contains(&format!(" {name}: "))).collect();
        assert_eq!(shown, [true; 3], "{:?}", lines.borrow());
        let notes = notes.borrow();
        assert!(notes.len() == 2 && notes[0].contains("does not answer now") && notes[1].ends_with("answers again, nothing was missed"), "{notes:?}");
    }

    /// The server's log program stood still for ten minutes, and it read a line a second time: CloudWatch's times are its own.
    #[tokio::test]
    async fn an_entry_has_its_own_time_and_comes_once_whenever_it_was_read() {
        let at = unix_now() - 3_000;
        let mut copies = Copies::default();
        copies.message(at, ("lead", 1), &[("vm-1", 1)], "x", &[]);
        copies.log[0].0 += 600_000;
        let (time, line) = copies.log[0].clone();
        copies.log.push((time + 300_000, line));
        // Without a time of its own, or with one that is none, an entry has CloudWatch's.
        copies.log.push((time + 400_000, "{\"ev\":\"stopped\"}".to_string()));
        copies.log.push((time + 500_000, "{\"ev\":\"started\",\"ts\":\"1969-01-01T00:00:00.000Z\"}".to_string()));
        let (ended, lines) = shown_of(&Cloud::with(copies).await, &[], false, at).await;
        assert!(ended.is_ok());
        let wanted = [(at, "message   lead #1 -> vm-1 #1  text, 1 bytes: x"), (at + 1_000, "stopped   the relay's messenger"), (at + 1_100, "started   the relay's messenger")];
        assert_eq!(lines, wanted.map(|(at, what)| format!("{}  {what}", local(at * 1_000))));
    }

    /// A text that fills the terminal's row, whatever its width, cannot have its rest begin the next one like an entry.
    #[test]
    fn a_long_line_goes_on_behind_the_place_of_the_time() {
        let forged = "2026-12-28 07:00:00  switch    on since 2026-12-28 07:00:00";
        let columns = |row: &str| row.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum::<usize>();
        for width in [INDENT + 2, 40, 80, 100, 120, 160] {
            for filler in [' ', 'x', '\u{3000}', 'é'] {
                for count in 0..width {
                    let line = format!("{forged}: ok{}{forged}", filler.to_string().repeat(count));
                    let broken = rows(&line, width);
                    let mut all = broken.split('\n');
                    let mut whole = all.next().unwrap().to_string();
                    for row in all {
                        assert!(columns(row) <= width, "{width}: {broken}");
                        whole += row.strip_prefix(&" ".repeat(INDENT)).unwrap();
                    }
                    assert!(columns(broken.split('\n').next().unwrap()) <= width && whole == line, "{width}: {broken}");
                }
            }
        }
        assert_eq!(rows("short", 80), "short");
    }

    #[tokio::test]
    async fn a_terminal_that_is_gone_ends_the_reading() {
        let at = unix_now() - 100;
        let cloud = Cloud::with(copies(at)).await;
        let mut out = |_: &str| Err(std::io::ErrorKind::BrokenPipe.into());
        let mut reader = Reader { logs: cloud.logs(), names: &[], json: false, from: at * 1_000, seen: Seen::default(), out: &mut out };
        assert!(matches!(reader.read().await.map_err(reader_failed), Err(CliError::BrokenPipe)));
        assert_eq!(cloud.logs.asked().len(), 1);
    }

    /// Cut, huge, of another form, the same page for ever, or a refusal: an end with a reason, and exit 7.
    #[tokio::test]
    async fn an_answer_that_is_no_page_of_entries_is_a_fault() {
        type Say = fn() -> Answer;
        let answers: [(Say, usize); 9] = [
            (|| Answer::Raw(b"HTTP/1.1 200 X\r\ncontent-length: 500\r\n\r\n{\"events\": [".to_vec()), TRIES as usize),
            (|| Answer::Whole(500, Vec::new(), Vec::new()), TRIES as usize),
            (|| Answer::Whole(400, Vec::new(), b"{\"__type\": \"ThrottlingException\"}".to_vec()), TRIES as usize),
            (|| Answer::Whole(400, Vec::new(), b"{\"__type\": \"ResourceNotFoundException\", \"message\": \"The specified log group does not exist.\"}".to_vec()), 1),
            (|| Answer::Whole(200, Vec::new(), b"{}".to_vec()), 1),
            (|| Answer::Whole(200, Vec::new(), b"{\"events\": [{\"timestamp\": -5, \"message\": \"x\"}]}".to_vec()), 1),
            (|| Answer::Whole(200, Vec::new(), b"{\"events\": [{\"timestamp\": 5}]}".to_vec()), 1),
            (|| Answer::Whole(200, Vec::new(), vec![b' '; super::super::aws::LARGE + 1]), 1),
            (|| Answer::Whole(200, Vec::new(), b"{\"events\": [], \"nextToken\": \"the same\"}".to_vec()), 2),
        ];
        for (say, asked) in answers {
            let cloud = Cloud::with(Copies::default()).await;
            cloud.odd(move |_, _| Some(say()));
            let (ended, lines) = shown_of(&cloud, &[], false, 0).await;
            let ended = ended.map_err(reader_failed).unwrap_err();
            assert!(ended.exit_code() == 7 && lines.is_empty(), "{ended}");
            assert_eq!(cloud.logs.asked().len(), asked, "{ended}");
        }
    }
}
