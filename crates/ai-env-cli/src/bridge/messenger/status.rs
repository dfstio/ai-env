//! `ai-env messenger status [--json]`: what this Mac knows alone (the names of `agents.toml` and their tokens), then, as ops,
//! the owner's switch and blocks, the relay's newest status line, what waits for each name and the pauses that hold. Its
//! rows, marks and exits are those of `ai-env relay status`, which shows [`messenger_row`] too; the doctor has [`doctor_row`].
//!
//! It reads the entries of `CONTROL`, of `NAMES` and of each pair of names, and of each inbox only what is behind the oldest
//! message that waits: never the whole table.
use super::agents::Agents;
use super::aws::{b, n, s, Aws, Fault, Logs, Table};
use super::client::{TokenFile, TokenSource as _};
use super::control::PARTITION;
use super::log::time_of;
use super::paths::Folder;
use super::tokens::State;
use super::{listed, stack};
use crate::bridge::egress::RELAY_LOG_GROUP;
use crate::bridge::relay::agent::time_left;
use crate::bridge::relay::cli::runtime;
use crate::bridge::relay::ops::{Mark, Report};
use crate::bridge::title::inert;
use crate::commands::{DoctorLine, Tag};
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::time::{rfc3339_utc, unix_now, unix_now_ms};
use ai_env_messenger::limits::{CLOCK_SKEW_S, PAUSE_S, WAIT_S};
use ai_env_messenger::names::valid_name;
use ai_env_messenger::token::{self, Claims};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const WHAT: &str = "messenger status";
/// The keys of `--json`'s object.
const JSON_KEYS: [&str; 7] = ["mac", "switch", "blocked", "relay", "waiting", "pauses", "status"];
/// With less than this left a token's row warns.
const SOON_S: u64 = 86_400;
/// How far back the relay's status line is looked for. It writes one every 5 minutes.
const LINE_S: u64 = 900;
/// So many entries of one inbox are read at most.
const INBOX_MAX: usize = 20_000;

/// `ai-env messenger status`.
pub(super) fn cmd_status(store: &Keystore, json: bool) -> Result<()> {
    let (ctx, table) = stack(WHAT)?;
    let mut report = Report::of(WHAT, &JSON_KEYS);
    let here = mac_rows(&Folder::of(store), unix_now(), &mut report);
    // As `relay status` does it: this Mac's rows stand whatever stops the rest, and `--json` prints no partial object.
    let aws = ctx.operator(WHAT).and_then(|op| Ok((Table { name: table, aws: Aws::of(WHAT, &op)? }, Logs { aws: Aws::of(WHAT, &op)? }, runtime()?)));
    let (table, logs, runtime) = match aws {
        Ok(aws) => aws,
        Err(e) => {
            if !json {
                report.print_rows();
            }
            return Err(e);
        }
    };
    runtime.block_on(async {
        let line_at = match ctx.instance() {
            Ok(instance) => relay_rows(&logs, &instance, &mut report).await,
            Err(e) => {
                report.row(Mark::Unknown, format!("relay: {e}"));
                None
            }
        };
        if let Err(fault) = table_rows(&table, &here, line_at, unix_now(), &mut report).await {
            report.row(Mark::Unknown, format!("table: it could not be read to its end: {}", fault.text));
        }
    });
    report.finish(json)
}

/// The claims of the token of `name` on this Mac, or what is wrong with its file.
fn token_of(folder: &Folder, name: &str) -> std::result::Result<Claims, String> {
    let held = TokenFile(folder.token(name)).token().map_err(|f| f.text)?;
    token::peek(held.expose()).ok().filter(|claims| claims.sub == name).ok_or_else(|| "its file holds no messenger token of this name".to_string())
}

/// Why a file cannot be used, in one line, without the example that follows.
fn brief(e: &CliError) -> String {
    let text = e.to_string();
    text.lines().next().unwrap_or_default().split(", one table").next().unwrap_or_default().to_string()
}

/// What this Mac knows, for the rows of the table.
#[derive(Default)]
struct Here {
    /// Every sender and receiver of a right.
    pairs: BTreeSet<(String, String)>,
    /// The `iat` of each name's token that has not ended.
    signed: BTreeMap<String, u64>,
}

/// This Mac's rows, without AWS: `agents.toml`, the token of each of its names, and the tokens of names that left it.
fn mac_rows(folder: &Folder, now: u64, report: &mut Report) -> Here {
    let mut here = Here::default();
    let mut doc = json!({"agents": null, "gone": []});
    let mut last = BTreeMap::new();
    match State::load(folder) {
        Ok(state) => last = state.agents,
        Err(e) => report.row(Mark::Warn, brief(&e)),
    }
    for (from, row) in &last {
        here.pairs.extend(row.to.iter().map(|to| (from.clone(), to.clone())));
    }
    let agents = match Agents::load(&folder.agents()) {
        Ok(agents) => agents,
        Err(e) => {
            report.row(Mark::No, brief(&e));
            report.doc.insert("mac".into(), doc);
            return here;
        }
    };
    report.row(Mark::Ok, format!("agents.toml: {} name(s)", agents.0.len()));
    let is_revoked = |name: &String| last.get(name).is_some_and(|row| row.revoked);
    let mut rows = Vec::new();
    for (name, agent) in &agents.0 {
        here.pairs.extend(agent.to.iter().map(|to| (name.clone(), to.clone())));
        let cure = format!("ai-env messenger tokens --only {name}");
        let token = token_of(folder, name);
        here.signed.extend(token.iter().filter(|claims| claims.exp > now).map(|claims| (name.clone(), claims.iat)));
        let (mark, text, until) = match token {
            Err(why) => (Mark::No, format!("no token on this Mac ({why}): {cure}"), None),
            Ok(claims) if claims.exp <= now => (Mark::No, format!("its token ended {}: {cure}", rfc3339_utc(claims.exp)), Some(claims.exp)),
            Ok(_) if is_revoked(name) => (Mark::Warn, format!("you revoked it, and the relay takes its token no more: ai-env messenger release {name}, if you did not yet, then {cure}"), None),
            Ok(claims) => {
                let left = claims.exp - now;
                let mut text = format!("its token runs until {} ({} left)", rfc3339_utc(claims.exp), time_left(left));
                let differs = claims.to != agent.to || claims.per_hour != agent.per_hour;
                if differs {
                    text += &format!("; agents.toml says something else than it ({} at {} an hour, not {} at {})", listed(&agent.to), agent.per_hour, listed(&claims.to), claims.per_hour);
                }
                if differs || left < SOON_S { (Mark::Warn, format!("{text}: {cure}"), Some(claims.exp)) } else { (Mark::Ok, text, Some(claims.exp)) }
            }
        };
        rows.push(json!({"name": name, "until": until}));
        report.row(mark, format!("{}: {text}", listed([name])));
    }
    doc["agents"] = rows.into();
    let files = std::fs::read_dir(folder.tokens()).into_iter().flatten().flatten().filter_map(|f| f.file_name().to_str()?.strip_suffix(".jwt").map(str::to_string));
    let gone: BTreeSet<String> = files.filter(|name| valid_name(name)).chain(last.keys().cloned()).filter(|name| !agents.0.contains_key(name) && !is_revoked(name)).collect();
    let mut rows = Vec::new();
    for name in gone {
        // Its file is deleted by the next `tokens`; until its end a copy of it is as good as it was.
        let until = token_of(folder, &name).ok().map(|claims| claims.exp).max(last.get(&name).map(|row| row.exp)).filter(|until| *until > now);
        let Some(until) = until else { continue };
        report.row(Mark::Warn, format!("{}: not in agents.toml any more, but its token is good until {}, unless you ended it: ai-env messenger revoke {name}", listed([&name]), rfc3339_utc(until)));
        rows.push(json!({"name": name, "until": until}));
    }
    doc["gone"] = rows.into();
    report.doc.insert("mac".into(), doc);
    here
}

/// What the relay's status line says of its messenger: whether it ran when the line was written or why not, and its numbers.
/// `None` for the line of a relay from before the messenger.
pub(crate) fn messenger_row(line: &Value, now: u64) -> Option<(Mark, String)> {
    let word = line.get("messenger")?;
    let field = |name: &str| line.get(name).and_then(Value::as_u64);
    let time = |name: &str, none: &str| field(name).filter(|at| *at > 0).map_or_else(|| none.to_string(), rfc3339_utc);
    let count = |name: &str| field(name).map_or_else(|| "?".to_string(), |n| n.to_string());
    let at = time_of(line);
    let numbers = format!(
        "as of {}; {} listener(s), {} in its queue, {} entries lost, {} log lines dropped; last good write to S3 {}, to the table {}; its AWS keys good until {}",
        at.map_or_else(|| "?".to_string(), |at| format!("{} ({} ago)", rfc3339_utc(at), time_left(now.saturating_sub(at)))),
        count("messenger_listeners"),
        count("messenger_waiting"),
        count("messenger_lost"),
        count("messenger_log_dropped"),
        time("messenger_bucket_good", "never"),
        time("messenger_table_good", "never"),
        time("messenger_keys_until", "never")
    );
    let sound = at.is_some() && field("messenger_lost") == Some(0) && field("messenger_log_dropped") == Some(0) && field("messenger_keys_until").is_some_and(|until| until > now);
    Some(match word.as_str() {
        Some("none") => (Mark::Note, "messenger: this relay runs without one".to_string()),
        Some("on") => (if sound { Mark::Ok } else { Mark::Warn }, format!("messenger: it runs, {numbers}")),
        Some("off") => (Mark::Warn, format!("messenger: it does not run ({}), {numbers}", inert(line["messenger_why"].as_str().unwrap_or("the relay gives no reason")))),
        _ => (Mark::Warn, "messenger: the relay's status line says of it what this ai-env does not know".to_string()),
    })
}

/// The relay's newest status line: whether the messenger runs. Here it is a finding when it does not, but for the owner's own
/// switch, which has a row. The line's time.
async fn relay_rows(logs: &Logs, instance: &str, report: &mut Report) -> Option<u64> {
    let from = unix_now_ms().saturating_sub(LINE_S * 1_000);
    let ask = json!({"logGroupName": RELAY_LOG_GROUP, "logStreamNames": [format!("{instance}/requests")], "startTime": from, "filterPattern": r#"{ $.ev = "status" }"#});
    let mut newest: Option<(u64, Value)> = None;
    let read = logs.each(ask, |events| {
        for event in events {
            let Some(line) = serde_json::from_str::<Value>(&event.line).ok().filter(|line| line["ev"] == "status") else { continue };
            if newest.as_ref().is_none_or(|(at, _)| event.at >= *at) {
                newest = Some((event.at, line));
            }
        }
        true
    });
    if let Err(fault) = read.await {
        report.row(Mark::Unknown, format!("messenger: the relay's status line could not be read ({})", fault.text));
        return None;
    }
    let Some((_, line)) = newest else {
        report.row(Mark::No, format!("messenger: the relay wrote no status line in {} min: does it run? ai-env relay status", LINE_S / 60));
        return None;
    };
    let switched_off = line["messenger"] == "off" && line["messenger_why"] == "switched off";
    match messenger_row(&line, unix_now()) {
        None => report.row(Mark::No, "messenger: this relay is older than the messenger".to_string()),
        Some((mark, text)) => report.row(if line["messenger"] == "on" || switched_off { mark } else { Mark::No }, text),
    }
    let fields = line.as_object().into_iter().flatten().filter(|(name, _)| name.starts_with("messenger"));
    report.doc.insert("relay".into(), fields.map(|(name, value)| (name.clone(), value.clone())).collect());
    time_of(&line)
}

/// What the table says: the switch, and whether the relay's line of `line_at` is older than that; the blocked names and the
/// tokens on this Mac that a revocation ended; what waits for each name; the pauses between the names that this Mac knows.
async fn table_rows(table: &Table, here: &Here, line_at: Option<u64>, now: u64, report: &mut Report) -> std::result::Result<(), Fault> {
    let (mut switch, mut revoked, mut lifted) = (None, Vec::new(), BTreeMap::new());
    // Read as the relay reads them: what cannot be read opens nothing.
    let entry = |item: &Value| {
        let sk = s(item, "sk").unwrap_or_default();
        if sk == "SWITCH" {
            switch = Some((b(item, "on") == Some(true) && n(item, "at").is_some(), n(item, "at").unwrap_or(0)));
        } else if let Some(name) = sk.strip_prefix("NAME#") {
            let at = n(item, "at");
            revoked.push((name.to_string(), at.unwrap_or(0), at.is_some() && n(item, "released").unwrap_or(0) > 0));
        } else if let (Some(pair), Some(at)) = (sk.strip_prefix("PAUSE#"), n(item, "lifted")) {
            lifted.insert(pair.to_string(), at);
        }
        true
    };
    table.each(PARTITION, None, false, entry).await?;
    let since = |at: u64| format!("{}{}", rfc3339_utc(at), if line_at.is_some_and(|line_at| at > line_at) { ", after the relay wrote the line above" } else { "" });
    match switch {
        Some((true, at)) => report.row(Mark::Ok, format!("switch: on since {}", since(at))),
        Some((false, at)) => report.row(Mark::Warn, format!("switch: off since {}, so nobody can send or read: ai-env messenger on", since(at))),
        None => report.row(Mark::Warn, "switch: never set, and until then the messenger is off: ai-env messenger on".to_string()),
    }
    report.doc.insert("switch".into(), switch.map_or(Value::Null, |(on, at)| json!({"on": on, "at": at})));
    for (name, at, is_released) in &revoked {
        let (who, at_text, name) = (shown(name), rfc3339_utc(*at), inert(name));
        // The relay's rule: what was signed until the revocation stays refused, also after the release.
        let is_refused = here.signed.get(name.as_ref()).is_some_and(|iat| iat <= at);
        match (is_released, is_refused) {
            (true, false) => {}
            (true, true) => report.row(Mark::No, format!("{who}: it is let in again, but the relay refuses its token, which is from before you revoked it {at_text}: ai-env messenger tokens --only {name}")),
            (false, true) => report.row(Mark::Warn, format!("{who}: blocked since {at_text}, and its token is refused for good: ai-env messenger release {name}, then ai-env messenger tokens --only {name}")),
            (false, false) => report.row(Mark::Note, format!("{who}: blocked since {at_text}: ai-env messenger release {name} lets it in again")),
        }
    }
    report.doc.insert("blocked".into(), revoked.iter().filter(|(.., is_released)| !is_released).map(|(name, at, _)| json!({"name": name, "at": at})).collect());

    let mut names = Vec::new();
    table.each("NAMES", None, false, |item| {
        names.push((s(item, "sk").unwrap_or_default().to_string(), n(item, "low").zip(n(item, "start")).map(|(low, start)| low.max(start))));
        true
    })
    .await?;
    let mut waiting = Vec::new();
    for (name, low) in &names {
        let Some(low) = low else {
            report.row(Mark::Unknown, format!("{}: its entry in the table cannot be read", shown(name)));
            continue;
        };
        let inbox = Inbox::read(table, name, *low, INBOX_MAX, now).await?;
        report.row(inbox.mark(), format!("{}: {}", shown(name), inbox.text()));
        waiting.push(json!({"name": name, "count": inbox.count, "oldest": inbox.oldest, "more": inbox.more, "unread": inbox.unread}));
    }
    report.doc.insert("waiting".into(), waiting.into());

    let mut pauses = Vec::new();
    for (from, to) in &here.pairs {
        let Some(item) = table.get(&format!("PAIR#{from}#{to}"), "P").await? else { continue };
        let Some(began) = n(&item, "paused") else {
            report.row(Mark::Unknown, format!("the pair {} to {}: its entry in the table cannot be read", shown(from), shown(to)));
            continue;
        };
        // As the relay decides it: over by itself after an hour, or lifted after it began.
        let is_lifted = lifted.get(&format!("{from}#{to}")).is_some_and(|at| *at > began && *at <= now + CLOCK_SKEW_S);
        let until = began.saturating_add(PAUSE_S);
        if began == 0 || now >= until || is_lifted {
            continue;
        }
        report.row(Mark::Warn, format!("{} sent {} too much, so nothing more of it is taken until {}: ai-env messenger unpause {from} {to}", shown(from), shown(to), rfc3339_utc(until)));
        pauses.push(json!({"from": from, "to": to, "until": until}));
    }
    report.doc.insert("pauses".into(), pauses.into());
    Ok(())
}

/// A name of the table for a person.
fn shown(name: &str) -> String {
    listed([inert(name)])
}

/// What waits for one name.
#[derive(Debug, Default, PartialEq, Eq)]
struct Inbox {
    /// Entries that were looked at.
    read: usize,
    /// Those that wait.
    count: usize,
    /// When the oldest was stored.
    oldest: Option<u64>,
    /// Entries that cannot be read.
    unread: usize,
    /// There are more than were read.
    more: bool,
}

impl Inbox {
    /// The entries from the number `low` on, at most `max`: below it all are at their end.
    async fn read(table: &Table, name: &str, low: u64, max: usize, now: u64) -> std::result::Result<Inbox, Fault> {
        let mut inbox = Inbox::default();
        let entry = |item: &Value| {
            if inbox.read == max {
                inbox.more = true;
                return false;
            }
            inbox.read += 1;
            match (s(item, "dir"), s(item, "state"), n(item, "at")) {
                (Some("out"), _, _) => {}
                // What waited for 7 days has expired, also before the relay writes it down.
                (Some("in"), Some(state), Some(at)) => {
                    if matches!(state, "stored" | "handed" | "waiting_owner") && now < at.saturating_add(WAIT_S) {
                        inbox.count += 1;
                        inbox.oldest = Some(inbox.oldest.map_or(at, |oldest| oldest.min(at)));
                    }
                }
                _ => inbox.unread += 1,
            }
            true
        };
        table.each(&format!("BOX#{name}"), Some(&format!("N#{low:012}")), false, entry).await?;
        Ok(inbox)
    }

    /// What was not read, or not found among those that were, may wait.
    fn mark(&self) -> Mark {
        if self.unread > 0 || (self.more && self.count == 0) { Mark::Unknown } else { Mark::Ok }
    }

    fn text(&self) -> String {
        let mut text = match self.oldest {
            None if self.more => format!("none of its first {} entries waits, and what is behind them was not read", self.read),
            None => "nothing waits".to_string(),
            Some(oldest) => format!("{}{} message(s) wait, the oldest since {}", if self.more { "at least " } else { "" }, self.count, rfc3339_utc(oldest)),
        };
        if self.unread > 0 {
            text += &format!("; {} of its entries cannot be read", self.unread);
        }
        text
    }
}

/// The doctor's row, from this Mac's files alone: whether the stack has a messenger, how many names have a good token, and when
/// the next one ends.
#[must_use]
pub(crate) fn doctor_row(has_messenger: bool, store: &Keystore, now: u64) -> DoctorLine {
    if !has_messenger {
        return DoctorLine::row(Tag::Skip, "messenger: this stack has none");
    }
    doctor_row_of(&Folder::of(store), now)
}

fn doctor_row_of(folder: &Folder, now: u64) -> DoctorLine {
    const CURE: &str = "ai-env messenger tokens (one Touch ID)";
    let agents = match Agents::load(&folder.agents()) {
        Ok(agents) => agents,
        Err(e) => return DoctorLine::row(Tag::Warn, format!("messenger: {}", brief(&e))),
    };
    let state = match State::load(folder) {
        Ok(state) => state.agents,
        Err(e) => return DoctorLine::row(Tag::Warn, format!("messenger: {}", brief(&e))),
    };
    let names = agents.0.keys().filter(|name| !state.get(*name).is_some_and(|row| row.revoked));
    let ends: Vec<u64> = names.filter_map(|name| token_of(folder, name).ok()).map(|claims| claims.exp).filter(|exp| *exp > now).collect();
    let have = format!("messenger: {} of {} names have a good token", ends.len(), agents.0.len());
    let Some(next) = ends.iter().min().copied() else { return DoctorLine::row(Tag::Warn, format!("{have}  <- {CURE}")) };
    let text = format!("{have}, the next one ends {} ({} left)", rfc3339_utc(next), time_left(next - now));
    if ends.len() < agents.0.len() || next - now < SOON_S { DoctorLine::row(Tag::Warn, format!("{text}  <- {CURE}")) } else { DoctorLine::row(Tag::Ok, text) }
}

#[cfg(test)]
mod tests {
    use super::super::stand_in::cloud::{item, number, text, Cloud, Copies};
    use super::super::stand_in::server::{assert_signed, Answer};
    use super::super::tokens::Signed;
    use super::*;
    use crate::wire::time::rfc3339_utc_ms;
    use ai_env_messenger::limits::{PER_HOUR_DEFAULT, TOKEN_TTL_S};
    use ai_env_messenger::wire::State as Of;
    use ai_env_worker::mldsa::MlDsa65Key;

    const DAY: u64 = 86_400;
    const INSTANCE: &str = "i-0123456789abcdef0";

    /// A messenger's folder with this `agents.toml`.
    fn folder(agents: &str) -> (tempfile::TempDir, Folder) {
        let dir = tempfile::tempdir().unwrap();
        let folder = Folder::at(dir.path());
        std::fs::create_dir(folder.tokens()).unwrap();
        std::fs::write(folder.agents(), agents).unwrap();
        (dir, folder)
    }

    /// Puts a token of `name` in its file, which ends at `exp`.
    fn token(folder: &Folder, name: &str, to: &[&str], per_hour: u32, exp: u64) {
        let key = MlDsa65Key::generate().unwrap();
        let claims = Claims {
            iss: "this-mac".to_string(),
            sub: name.to_string(),
            aud: token::audience("ai-env-relay"),
            iat: exp - TOKEN_TTL_S,
            exp,
            ttl: TOKEN_TTL_S,
            jti: uuid::Uuid::now_v7().to_string(),
            per_hour,
            to: to.iter().map(|to| to.to_string()).collect(),
        };
        let input = token::signing_input(&key.public_key().kid(), &claims).unwrap();
        folder.write(&folder.token(name), &token::assemble(&input, &key.sign(input.as_bytes()).unwrap())).unwrap();
    }

    fn rows(report: &Report) -> Vec<(Mark, &str)> {
        report.rows.iter().map(|(mark, text)| (*mark, text.as_str())).collect()
    }

    fn report() -> Report {
        Report::of(WHAT, &JSON_KEYS)
    }

    /// What this Mac knows: the pairs of names, and no token.
    fn here(all: &[(&str, &str)]) -> Here {
        Here { pairs: all.iter().map(|(from, to)| (from.to_string(), to.to_string())).collect(), signed: BTreeMap::new() }
    }

    fn row_of(name: &str, exp: u64, revoked: bool) -> (String, Signed) {
        (name.to_string(), Signed { iat: exp - TOKEN_TTL_S, exp, jti: "j".to_string(), kid: "k".to_string(), to: vec!["old".to_string()], per_hour: 1, waiting: false, revoked })
    }

    #[test]
    fn this_macs_rows_say_of_each_name_what_its_token_is() {
        let (_dir, folder) = folder("[agent.good]\nto = [\"soon\"]\n[agent.soon]\nto = [\"good\"]\n[agent.ended]\nto = [\"good\"]\n[agent.none]\nto = [\"good\"]\n[agent.list]\nto = [\"good\", \"soon\"]\n[agent.limit]\nto = [\"good\"]\nper_hour = 7\n[agent.wrong]\nto = [\"good\"]\n[agent.broken]\nto = [\"good\"]\n[agent.shut]\nto = [\"good\"]\n");
        let now = unix_now();
        for (name, to, left) in [("good", "soon", 3 * DAY), ("soon", "good", DAY - 60), ("list", "good", 3 * DAY), ("limit", "good", 3 * DAY), ("gone", "good", 2 * DAY), ("shut", "good", 3 * DAY)] {
            token(&folder, name, &[to], PER_HOUR_DEFAULT, now + left);
        }
        token(&folder, "ended", &["good"], PER_HOUR_DEFAULT, now);
        // Another name's token, and what is none.
        std::fs::copy(folder.token("good"), folder.token("wrong")).unwrap();
        std::fs::write(folder.token("broken"), "a b").unwrap();
        // A name whose file is deleted has a token still, wherever a copy of it is. Another one's has ended, a third one's was
        // revoked, and so was the one of a name that is in agents.toml.
        let mut state = State::load(&folder).unwrap();
        state.agents.extend([row_of("copied", now + DAY, false), row_of("over", now - 5, false), row_of("stopped", now + DAY, true), row_of("shut", now + 3 * DAY, true)]);
        state.save(&folder).unwrap();

        let mut report = report();
        let Here { pairs: all, signed } = mac_rows(&folder, now, &mut report);
        let at = |left: u64| rfc3339_utc(now + left);
        let none = |name: &str| format!("ai-env messenger tokens --only {name}");
        let wanted: Vec<(Mark, String)> = vec![
            (Mark::Ok, "agents.toml: 9 name(s)".into()),
            (Mark::No, format!("`broken`: no token on this Mac ({} holds no token: the owner makes a new one with ai-env messenger tokens): {}", folder.token("broken").display(), none("broken"))),
            (Mark::No, format!("`ended`: its token ended {}: {}", at(0), none("ended"))),
            (Mark::Ok, format!("`good`: its token runs until {} (3 d 0 h left)", at(3 * DAY))),
            (Mark::Warn, format!("`limit`: its token runs until {} (3 d 0 h left); agents.toml says something else than it (`good` at 7 an hour, not `good` at 60): {}", at(3 * DAY), none("limit"))),
            (Mark::Warn, format!("`list`: its token runs until {} (3 d 0 h left); agents.toml says something else than it (`good`, `soon` at 60 an hour, not `good` at 60): {}", at(3 * DAY), none("list"))),
            (Mark::No, format!("`none`: no token on this Mac (there is no token here ({}): the owner makes one with ai-env messenger tokens): {}", folder.token("none").display(), none("none"))),
            (Mark::Warn, format!("`shut`: you revoked it, and the relay takes its token no more: ai-env messenger release shut, if you did not yet, then {}", none("shut"))),
            (Mark::Warn, format!("`soon`: its token runs until {} (23 h 59 min left): {}", at(DAY - 60), none("soon"))),
            (Mark::No, format!("`wrong`: no token on this Mac (its file holds no messenger token of this name): {}", none("wrong"))),
            (Mark::Warn, format!("`copied`: not in agents.toml any more, but its token is good until {}, unless you ended it: ai-env messenger revoke copied", at(DAY))),
            (Mark::Warn, format!("`gone`: not in agents.toml any more, but its token is good until {}, unless you ended it: ai-env messenger revoke gone", at(2 * DAY))),
        ];
        assert_eq!(rows(&report), wanted.iter().map(|(mark, text)| (*mark, text.as_str())).collect::<Vec<_>>());
        assert!(all.contains(&("copied".to_string(), "old".to_string())) && all.contains(&("list".to_string(), "soon".to_string())) && all.len() == 14, "{all:?}");
        // Each token that has not ended, for the table's revocations.
        assert_eq!(signed.keys().collect::<Vec<_>>(), ["good", "limit", "list", "shut", "soon"]);
        assert_eq!(signed["good"], now + 3 * DAY - TOKEN_TTL_S);
        assert_eq!(report.doc["mac"]["agents"].as_array().unwrap().len(), 9);
        assert_eq!(report.doc["mac"]["agents"][6], json!({"name": "shut", "until": null}));
        assert_eq!(report.doc["mac"]["gone"], json!([{"name": "copied", "until": now + DAY}, {"name": "gone", "until": now + 2 * DAY}]));
    }

    #[test]
    fn a_file_that_cannot_be_used_is_one_row() {
        let (_dir, folder) = folder("[agent.lead]\nto = []\n");
        for (agents, says) in [(Some("[agent.lead]\nto = []\n"), "`to` has 0 names"), (Some("x"), "agents.toml: "), (None, "not found: write it first")] {
            match agents {
                Some(agents) => std::fs::write(folder.agents(), agents).unwrap(),
                None => std::fs::remove_file(folder.agents()).unwrap(),
            }
            std::fs::write(folder.state(), "{").unwrap();
            let mut report = report();
            mac_rows(&folder, unix_now(), &mut report);
            assert_eq!(report.rows.iter().map(|(mark, _)| *mark).collect::<Vec<_>>(), [Mark::Warn, Mark::No], "{:?}", report.rows);
            assert!(report.rows[1].1.contains(says) && !report.rows[1].1.contains('\n'), "{:?}", report.rows);
            assert_eq!(report.finish(false).unwrap_err().to_string(), "messenger status: see the [NO ] rows");
            let line = doctor_row_of(&folder, unix_now());
            assert!(matches!(&line, DoctorLine::Row { tag: Tag::Warn, text } if text.starts_with("messenger: ") && text.contains(says)), "{line:?}");
        }
    }

    #[test]
    fn the_doctors_row_counts_good_tokens_and_warns_a_day_before_the_next_end() {
        let (dir, folder) = folder("[agent.a]\nto = [\"b\"]\n[agent.b]\nto = [\"a\"]\n");
        let now = unix_now();
        let row = |now: u64| match doctor_row_of(&folder, now) {
            DoctorLine::Row { tag, text } => (tag, text),
            other => panic!("{other:?}"),
        };
        assert_eq!(row(now), (Tag::Warn, "messenger: 0 of 2 names have a good token  <- ai-env messenger tokens (one Touch ID)".to_string()));
        token(&folder, "a", &["b"], 60, now + 5 * DAY);
        let next = rfc3339_utc(now + 5 * DAY);
        assert_eq!(row(now), (Tag::Warn, format!("messenger: 1 of 2 names have a good token, the next one ends {next} (5 d 0 h left)  <- ai-env messenger tokens (one Touch ID)")));
        token(&folder, "b", &["a"], 60, now + 6 * DAY);
        assert_eq!(row(now), (Tag::Ok, format!("messenger: 2 of 2 names have a good token, the next one ends {next} (5 d 0 h left)")));
        assert_eq!(row(now + 4 * DAY).0, Tag::Ok);
        assert_eq!(row(now + 4 * DAY + 1).0, Tag::Warn);
        assert_eq!(row(now + 5 * DAY).1, format!("messenger: 1 of 2 names have a good token, the next one ends {} (1 d 0 h left)  <- ai-env messenger tokens (one Touch ID)", rfc3339_utc(now + 6 * DAY)));
        // A token that a revocation ended is none, whatever its own end.
        let mut state = State::load(&folder).unwrap();
        state.agents.extend([row_of("a", now + 5 * DAY, true), row_of("b", now + 6 * DAY, false)]);
        state.save(&folder).unwrap();
        assert_eq!(row(now), (Tag::Warn, format!("messenger: 1 of 2 names have a good token, the next one ends {} (6 d 0 h left)  <- ai-env messenger tokens (one Touch ID)", rfc3339_utc(now + 6 * DAY))));
        std::fs::write(folder.state(), "{").unwrap();
        assert!(matches!(row(now), (Tag::Warn, text) if text.contains("state.json: ")), "what says that a token was revoked cannot be read");
        // Without a messenger nothing of the folder is read.
        let store = Keystore::resolve(Some(dir.path().join("none"))).unwrap();
        assert_eq!(doctor_row(false, &store, now), DoctorLine::row(Tag::Skip, "messenger: this stack has none"));
        assert!(matches!(doctor_row(true, &store, now), DoctorLine::Row { tag: Tag::Warn, .. }));
    }

    /// The relay's status line of 4 minutes before `now`, with these fields of its messenger.
    fn status(now: u64, messenger: &str, why: &str, keys_until: u64) -> Value {
        json!({"ts": rfc3339_utc_ms((now - 240) * 1_000), "protocol": 2, "messenger": messenger, "messenger_why": why, "messenger_listeners": 3, "messenger_waiting": 1, "messenger_lost": 0, "messenger_log_dropped": 0, "messenger_bucket_good": 1_766_900_000, "messenger_table_good": 0, "messenger_keys_until": keys_until})
    }

    #[test]
    fn the_status_lines_row_says_whether_the_messenger_runs() {
        let now = unix_now();
        let numbers = |lost: u64, until: &str| format!("as of {} (4 min ago); 3 listener(s), 1 in its queue, {lost} entries lost, 0 log lines dropped; last good write to S3 2025-12-28T05:33:20Z, to the table never; its AWS keys good until {until}", rfc3339_utc(now - 240));
        let until = rfc3339_utc(now + 60);
        assert_eq!(messenger_row(&status(now, "on", "", now + 60), now), Some((Mark::Ok, format!("messenger: it runs, {}", numbers(0, &until)))));
        assert_eq!(messenger_row(&status(now, "on", "", now), now).unwrap().0, Mark::Warn, "its keys ended");
        let mut lost = status(now, "on", "", now + 60);
        lost["messenger_lost"] = 2.into();
        assert_eq!(messenger_row(&lost, now), Some((Mark::Warn, format!("messenger: it runs, {}", numbers(2, &until)))));
        let mut dropped = status(now, "on", "", now + 60);
        dropped["messenger_log_dropped"] = 1.into();
        assert_eq!(messenger_row(&dropped, now).unwrap().0, Mark::Warn);
        assert_eq!(messenger_row(&status(now, "off", "no \u{1b}[2J keys", 0), now), Some((Mark::Warn, format!("messenger: it does not run (no \\u001b[2J keys), {}", numbers(0, "never")))));
        assert_eq!(messenger_row(&status(now, "none", "", 0), now), Some((Mark::Note, "messenger: this relay runs without one".to_string())));
        assert_eq!(messenger_row(&json!({"protocol": 2}), now), None, "an older relay");
        for odd in [json!({"messenger": 5}), json!({"messenger": null}), json!({"messenger": "maybe"})] {
            assert_eq!(messenger_row(&odd, now).unwrap().0, Mark::Warn, "{odd}");
        }
        // A line that does not say of when it is.
        let mut timeless = status(now, "on", "", now + 60);
        timeless["ts"] = "yesterday".into();
        assert!(matches!(messenger_row(&timeless, now), Some((Mark::Warn, text)) if text.starts_with("messenger: it runs, as of ?; ")));
        for odd in [json!({"messenger": "on"}), json!({"messenger": "on", "messenger_lost": "0", "messenger_keys_until": u64::MAX, "messenger_bucket_good": u64::MAX})] {
            assert_eq!(messenger_row(&odd, now).unwrap().0, Mark::Warn, "{odd}");
        }
    }

    #[tokio::test]
    async fn the_newest_status_line_counts_for_15_minutes() {
        let now = unix_now();
        let line = |fields: Value| {
            let mut line = fields;
            line["ev"] = "status".into();
            line.to_string()
        };
        let (on, off) = (line(status(now, "on", "", now + 60)), line(status(now, "off", "its table is away", now + 60)));
        let switched_off = line(status(now, "off", "switched off", now + 60));
        for (log, mark, says) in [
            (vec![(now - 300, off.clone()), (now - 5, on.clone())], Mark::Ok, "messenger: it runs, as of "),
            (vec![(now - 5, off.clone()), (now - 300, on.clone())], Mark::No, "messenger: it does not run (its table is away)"),
            (vec![(now - 5, switched_off)], Mark::Warn, "messenger: it does not run (switched off)"),
            (vec![(now - 5, line(status(now, "none", "", 0)))], Mark::No, "messenger: this relay runs without one"),
            (vec![(now - 5, line(json!({"protocol": 2})))], Mark::No, "messenger: this relay is older than the messenger"),
            (vec![(now - 901, on.clone())], Mark::No, "messenger: the relay wrote no status line in 15 min"),
            (vec![(now - 5, "status {".to_string())], Mark::No, "messenger: the relay wrote no status line in 15 min"),
            (vec![], Mark::No, "messenger: the relay wrote no status line in 15 min"),
        ] {
            let copies = Copies { log: log.into_iter().map(|(at, line)| (at * 1_000, line)).collect(), ..Copies::default() };
            let cloud = Cloud::with(copies).await;
            let mut report = report();
            let line_at = relay_rows(&cloud.logs(), INSTANCE, &mut report).await;
            assert_eq!(line_at.is_some(), !says.contains("wrote no status line") && !says.contains("is older than"), "{says}");
            assert!(report.rows.len() == 1 && report.rows[0].0 == mark && report.rows[0].1.starts_with(says), "{says}: {:?}", report.rows);
            let ask = cloud.logs.asked()[0].json();
            assert_eq!((ask["logGroupName"].as_str(), &ask["logStreamNames"]), (Some(RELAY_LOG_GROUP), &json!([format!("{INSTANCE}/requests")])));
        }
        let cloud = Cloud::with(Copies::default()).await;
        cloud.odd(|_, _| Some(Answer::Whole(200, Vec::new(), b"{}".to_vec())));
        let mut report = report();
        assert_eq!(relay_rows(&cloud.logs(), INSTANCE, &mut report).await, None);
        assert_eq!(report.rows[0].0, Mark::Unknown);
        assert_eq!(report.finish(false).unwrap_err().exit_code(), 7);
    }

    /// A table with a switch that is on, two names, and their messages.
    fn table(now: u64) -> Copies {
        let mut copies = Copies::default();
        copies.put("CONTROL", "SWITCH", json!({"on": {"BOOL": true}, "at": number(now - 500)}));
        copies.put("CONTROL", "NAME#bad", json!({"at": number(now - 50), "released": number(0)}));
        copies.put("CONTROL", "NAME#better", json!({"at": number(now - 50), "released": number(now - 5)}));
        copies.name("lead", 2);
        copies.name("vm-1", 7);
        let one = copies.message(now - 9 * DAY, ("lead", 1), &[("vm-1", 7)], "expired, and nobody wrote it down", &[]);
        assert!(!one.is_empty());
        for (n, state) in [(8, None), (9, Some(Of::Handed)), (10, Some(Of::WaitingOwner)), (11, Some(Of::Confirmed)), (12, Some(Of::Failed))] {
            let id = copies.message(now - 1_000 + n, ("lead", n), &[("vm-1", n)], "x", &[]);
            if let Some(state) = state {
                copies.step(&id, "vm-1", n, state, now - 10);
            }
        }
        // Below `low` nothing is read: here an entry that would be told.
        copies.put("BOX#vm-1", "N#000000000001", json!({"odd": text("x")}));
        copies
    }

    async fn table_report(cloud: &Cloud, all: &[(&str, &str)], now: u64) -> (std::result::Result<(), Fault>, Report) {
        let mut report = report();
        let ended = table_rows(&cloud.table(), &here(all), None, now, &mut report).await;
        (ended, report)
    }

    #[tokio::test]
    async fn the_table_says_who_is_blocked_what_waits_and_which_pauses_hold() {
        let now = unix_now();
        let mut copies = table(now);
        let pause = |copies: &mut Copies, from: &str, to: &str, began: u64| copies.put(&format!("PAIR#{from}#{to}"), "P", json!({"paused": number(began)}));
        pause(&mut copies, "lead", "vm-1", now - 60);
        pause(&mut copies, "vm-1", "lead", now - PAUSE_S);
        pause(&mut copies, "vm-2", "lead", now - 60);
        copies.put("CONTROL", "PAUSE#vm-2#lead", json!({"lifted": number(now - 30)}));
        pause(&mut copies, "vm-3", "lead", now - 60);
        copies.put("CONTROL", "PAUSE#vm-3#lead", json!({"lifted": number(now - 90)}));
        pause(&mut copies, "vm-4", "lead", 0);
        let cloud = Cloud::with(copies).await;
        let (ended, report) = table_report(&cloud, &[("lead", "vm-1"), ("vm-1", "lead"), ("vm-2", "lead"), ("vm-3", "lead"), ("vm-4", "lead"), ("vm-5", "lead")], now).await;
        ended.unwrap();
        let until = rfc3339_utc(now - 60 + PAUSE_S);
        let wanted = [
            (Mark::Ok, format!("switch: on since {}", rfc3339_utc(now - 500))),
            (Mark::Note, format!("`bad`: blocked since {}: ai-env messenger release bad lets it in again", rfc3339_utc(now - 50))),
            (Mark::Ok, "`lead`: nothing waits".to_string()),
            (Mark::Ok, format!("`vm-1`: 3 message(s) wait, the oldest since {}", rfc3339_utc(now - 992))),
            (Mark::Warn, format!("`lead` sent `vm-1` too much, so nothing more of it is taken until {until}: ai-env messenger unpause lead vm-1")),
            (Mark::Warn, format!("`vm-3` sent `lead` too much, so nothing more of it is taken until {until}: ai-env messenger unpause vm-3 lead")),
        ];
        assert_eq!(report.rows, wanted);
        assert_eq!(report.doc["waiting"], json!([{"name": "lead", "count": 0, "oldest": null, "more": false, "unread": 0}, {"name": "vm-1", "count": 3, "oldest": now - 992, "more": false, "unread": 0}]));
        assert_eq!(report.doc["switch"], json!({"on": true, "at": now - 500}));
        assert!(report.finish(false).is_ok());
        // Reads of single partitions and entries only.
        let asked = cloud.dynamo.asked();
        asked.iter().for_each(|a| assert_signed(a, "dynamodb", "dynamodb.eu-central-1.amazonaws.com", &cloud.id, &cloud.secret));
        assert!(asked.iter().all(|a| matches!(a.header("x-amz-target"), Some("DynamoDB_20120810.Query" | "DynamoDB_20120810.GetItem"))));
        let from: Vec<Value> = asked.iter().map(|a| a.json()["ExpressionAttributeValues"][":from"]["S"].clone()).filter(|v| !v.is_null()).collect();
        assert!(from.contains(&"N#000000000002".into()) && from.contains(&"N#000000000007".into()), "{from:?}");
    }

    /// The relay's rule: a token that was signed until the revocation is refused for good, one signed later once the name is
    /// released. What the table says of a block cannot be read: blocked.
    #[tokio::test]
    async fn a_token_that_a_revocation_ended_is_told_with_what_makes_a_new_one() {
        let now = unix_now();
        let at = now - 3_600;
        let of = rfc3339_utc(at);
        let released = json!({"at": number(at), "released": number(now - 1_800)});
        let blocked = json!({"at": number(at), "released": number(0)});
        let lets_in = format!("`vm-1`: blocked since {of}: ai-env messenger release vm-1 lets it in again");
        for (iat, entry, wanted) in [
            (at, &released, Some((Mark::No, format!("`vm-1`: it is let in again, but the relay refuses its token, which is from before you revoked it {of}: ai-env messenger tokens --only vm-1")))),
            (at + 1, &released, None),
            (at, &blocked, Some((Mark::Warn, format!("`vm-1`: blocked since {of}, and its token is refused for good: ai-env messenger release vm-1, then ai-env messenger tokens --only vm-1")))),
            (at + 1, &blocked, Some((Mark::Note, lets_in))),
            (at, &json!({"released": number(5)}), Some((Mark::Note, "`vm-1`: blocked since 1970-01-01T00:00:00Z: ai-env messenger release vm-1 lets it in again".to_string()))),
        ] {
            let mut copies = Copies::default();
            copies.put("CONTROL", "NAME#vm-1", entry.clone());
            let here = Here { signed: BTreeMap::from([("vm-1".to_string(), iat), ("lead".to_string(), 1)]), ..Here::default() };
            let mut report = report();
            table_rows(&Cloud::with(copies).await.table(), &here, None, now, &mut report).await.unwrap();
            assert_eq!(report.rows[1..], wanted.into_iter().collect::<Vec<_>>(), "{entry}");
            assert_eq!(report.doc["blocked"].as_array().unwrap().is_empty(), entry == &released);
        }
    }

    /// The line is up to 5 minutes old, the switch counts within 15 seconds.
    #[tokio::test]
    async fn a_switch_that_is_newer_than_the_relays_line_says_so() {
        let now = unix_now();
        for (at, is_after) in [(now - 30, true), (now - 240, false), (now - 500, false)] {
            for on in [true, false] {
                let mut copies = Copies::default();
                copies.put("CONTROL", "SWITCH", json!({"on": {"BOOL": on}, "at": number(at)}));
                let mut report = report();
                table_rows(&Cloud::with(copies).await.table(), &Here::default(), Some(now - 240), now, &mut report).await.unwrap();
                assert_eq!(report.rows[0].1.contains(&format!(" since {}, after the relay wrote the line above", rfc3339_utc(at))), is_after, "{:?}", report.rows);
            }
        }
    }

    /// Numbers below `start` belong to an earlier holder of the name, whatever `low` says.
    #[tokio::test]
    async fn what_an_earlier_holder_left_does_not_wait() {
        let now = unix_now();
        let mut copies = Copies::default();
        copies.name("vm-1", 1);
        item(&mut copies, "NAMES", "vm-1")["start"] = number(3);
        for n in 1..=3 {
            copies.message(now - 100 + n, ("lead", n), &[("vm-1", n)], "x", &[]);
        }
        let (ended, report) = table_report(&Cloud::with(copies).await, &[], now).await;
        ended.unwrap();
        assert_eq!(report.rows[1], (Mark::Ok, format!("`vm-1`: 1 message(s) wait, the oldest since {}", rfc3339_utc(now - 97))));
    }

    /// Whoever reads only a part of an inbox says so, and never that nothing waits.
    #[tokio::test]
    async fn an_inbox_that_was_not_read_to_its_end_says_so() {
        let now = unix_now();
        let mut copies = Copies::default();
        for n in 1..=4 {
            let id = copies.message(now - 100 + n, ("lead", n), &[("vm-1", n)], "x", &[]);
            if n <= 2 {
                copies.step(&id, "vm-1", n, Of::Confirmed, now - 50);
            }
        }
        let cloud = Cloud::with(copies).await;
        let oldest = rfc3339_utc(now - 97);
        for (max, mark, says) in [
            (4, Mark::Ok, format!("2 message(s) wait, the oldest since {oldest}")),
            (3, Mark::Ok, format!("at least 1 message(s) wait, the oldest since {oldest}")),
            (2, Mark::Unknown, "none of its first 2 entries waits, and what is behind them was not read".to_string()),
        ] {
            let inbox = Inbox::read(&cloud.table(), "vm-1", 1, max, now).await.unwrap();
            assert_eq!((inbox.mark(), inbox.text(), inbox.more), (mark, says, max < 4));
        }
    }

    #[tokio::test]
    async fn a_switch_that_is_off_or_was_never_set_warns() {
        let now = unix_now();
        for (switch, says) in [
            (Some(json!({"on": {"BOOL": false}, "at": number(now)})), "switch: off since "),
            (Some(json!({"on": {"BOOL": true}})), "switch: off since "),
            (Some(json!({"on": text("yes"), "at": number(now)})), "switch: off since "),
            (None, "switch: never set, "),
        ] {
            let mut copies = Copies::default();
            if let Some(switch) = switch {
                copies.put("CONTROL", "SWITCH", switch);
            }
            let (ended, report) = table_report(&Cloud::with(copies).await, &[], now).await;
            ended.unwrap();
            assert!(report.rows.len() == 1 && report.rows[0].0 == Mark::Warn && report.rows[0].1.starts_with(says) && report.rows[0].1.ends_with("ai-env messenger on"), "{:?}", report.rows);
        }
    }

    /// An entry that cannot be read is said, and the exit is 7; one of numbers beyond every time stops nothing.
    #[tokio::test]
    async fn what_cannot_be_read_never_counts_as_nothing() {
        let now = unix_now();
        for (pk, sk, item, says) in [
            ("BOX#vm-1", "N#000000000020", json!({"dir": text("in"), "state": text("stored")}), "`vm-1`: 3 message(s) wait"),
            ("BOX#vm-1", "N#000000000020", json!({}), "`vm-1`: 3 message(s) wait"),
            ("NAMES", "vm-9", json!({"next": number(1)}), "`vm-9`: its entry in the table cannot be read"),
            ("PAIR#lead#vm-1", "P", json!({"paused": text("5")}), "the pair `lead` to `vm-1`: its entry"),
        ] {
            let mut copies = table(now);
            copies.put(pk, sk, item);
            let (ended, report) = table_report(&Cloud::with(copies).await, &[("lead", "vm-1")], now).await;
            ended.unwrap();
            assert!(report.rows.iter().any(|(mark, text)| *mark == Mark::Unknown && text.starts_with(says)), "{says}: {:?}", report.rows);
            assert_eq!(report.finish(false).unwrap_err().exit_code(), 7);
        }
        let mut copies = table(now);
        copies.put("BOX#vm-1", "N#000000000020", json!({"dir": text("in"), "state": text("stored"), "at": number(u64::MAX)}));
        copies.put("PAIR#lead#vm-1", "P", json!({"paused": number(u64::MAX)}));
        copies.put("CONTROL", "NAME#\u{1b}[2J", json!({"at": number(u64::MAX)}));
        let (ended, report) = table_report(&Cloud::with(copies).await, &[("lead", "vm-1")], now).await;
        ended.unwrap();
        assert!(report.rows.iter().all(|(_, text)| !text.contains('\u{1b}')), "{:?}", report.rows);
        assert!(report.rows.iter().any(|(_, text)| text.starts_with("`vm-1`: 4 message(s) wait")), "{:?}", report.rows);
    }

    #[tokio::test]
    async fn an_answer_of_the_table_that_is_none_ends_its_rows() {
        type Say = fn() -> Answer;
        let answers: [Say; 7] = [
            || Answer::Raw(b"HTTP/1.1 200 X\r\ncontent-length: 500\r\n\r\n{\"Items\": [".to_vec()),
            || Answer::Whole(200, Vec::new(), b"{}".to_vec()),
            || Answer::Whole(200, Vec::new(), b"[]".to_vec()),
            || Answer::Whole(200, Vec::new(), b"{\"Items\": {}}".to_vec()),
            || Answer::Whole(200, Vec::new(), vec![b' '; super::super::aws::LARGE + 1]),
            || Answer::Whole(400, Vec::new(), b"{\"__type\": \"com.amazon.coral.service#AccessDeniedException\", \"Message\": \"no\"}".to_vec()),
            || Answer::Whole(200, Vec::new(), b"{\"Items\": [], \"LastEvaluatedKey\": {\"pk\": {\"S\": \"x\"}}}".to_vec()),
        ];
        for say in answers {
            // The switch and the names are read, an inbox is not.
            let cloud = Cloud::with(table(unix_now())).await;
            cloud.odd(move |_, asked| asked.json()["ExpressionAttributeValues"][":pk"]["S"].as_str().is_some_and(|pk| pk.starts_with("BOX#")).then(say));
            let (ended, report) = table_report(&cloud, &[], unix_now()).await;
            let fault = ended.unwrap_err();
            assert!(!fault.text.is_empty() && report.rows.len() == 2, "{fault:?} {:?}", report.rows);
        }
    }
}
