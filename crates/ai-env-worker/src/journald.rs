//! The journal of the worker's own host, for the units its config lists, read with `journalctl` one call at a time.
//!
//! Every argument of the command is this file's own but the unit's name, which is one of the config's, equal byte for byte
//! and without a pattern character. What an agent gets of a record is its time, its priority, its unit and its message,
//! masked; the journal's other fields (command lines, paths, user ids) are never read into an answer.

use std::borrow::Cow;
use std::fmt;
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

use ai_env_source::redact::Rule;
use ai_env_source::scope::{self, LINES_MAX, LOOKBACK_MAX_S, NOT_GRANTED};
use ai_env_source::serde_json::{self, json};
use ai_env_source::{
    read_capped, wire, BoxFuture, CallContext, CallRequest, DataSource, Limits, OpDescriptor, Output, Page, Redactor, Sensitivity, SourceDescriptor, SourceError,
    SourceKind, LINE_CUT,
};
use serde::de::{Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

/// By its full path: the worker's `PATH` chooses no program.
const JOURNALCTL: &str = "/usr/bin/journalctl";
/// The most units of one source.
const UNITS_MAX: usize = 64;
/// The lines of a call that names no number; the most is [`LINES_MAX`].
const LINES_DEFAULT: u32 = 100;
/// The most bytes of one message.
const MESSAGE_CUT: usize = 4_096;
/// The most bytes read from `journalctl` for one call.
const RAW_MAX: u64 = 4 << 20;
/// What a page's JSON holds beside its items, at most.
const ENVELOPE: usize = 64;
/// The types a unit's name ends in. Not `.slice`: `--unit` answers for every unit inside one.
const UNIT_TYPES: [&str; 10] = [".service", ".socket", ".timer", ".mount", ".automount", ".path", ".target", ".swap", ".device", ".scope"];
/// The unit of systemd's own lines, which `--unit` answers too when they are about the unit asked for.
const SYSTEMD: &str = "init.scope";
/// The two heads of PEM's marker lines.
const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_END: &str = "-----END ";
/// A marker that opens a block for the redactor, before a window that starts inside one.
const PEM_OPENS: &str = "-----BEGIN TEST X-----";

/// The host's journal as a data source of kind `Logs`: `units` lists the units, `tail` answers the newest lines of one. It
/// honors a token's scope: units, look-back and lines. Its process needs the group `systemd-journal`.
#[derive(Debug)]
pub struct JournaldSource {
    name: String,
    units: Vec<String>,
    env: String,
    sensitivity: Sensitivity,
    redactor: Redactor,
    /// `journalctl`, with what stands before this file's own arguments: the tests run a script instead.
    program: Vec<String>,
}

/// Units refused, by their place and never by their value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct JournaldError(String);

impl JournaldSource {
    /// A source called `name` of these units, 1 to 64 full names with their type, such as `name.service`.
    pub fn new(name: impl Into<String>, units: Vec<String>) -> Result<JournaldSource, JournaldError> {
        if units.is_empty() || units.len() > UNITS_MAX {
            return Err(JournaldError(format!("units: 1 to {UNITS_MAX} names")));
        }
        for (i, unit) in units.iter().enumerate() {
            if !scope::valid_unit(unit) || !UNIT_TYPES.iter().any(|t| unit.strip_suffix(t).is_some_and(|name| !name.is_empty())) {
                return Err(JournaldError(format!("units[{i}]: a full unit name with its type, such as name.service")));
            }
            if units[..i].contains(unit) {
                return Err(JournaldError(format!("units[{i}]: twice")));
            }
        }
        let program = vec![JOURNALCTL.to_string()];
        Ok(JournaldSource { name: name.into(), units, env: String::new(), sensitivity: Sensitivity::Internal, redactor: Redactor::new(), program })
    }

    /// The same source of this environment (`prod`); none by default.
    #[must_use]
    pub fn with_env(mut self, env: impl Into<String>) -> Self {
        self.env = env.into();
        self
    }

    /// The same source of this sensitivity; `Internal` by default.
    #[must_use]
    pub fn with_sensitivity(mut self, s: Sensitivity) -> Self {
        self.sensitivity = s;
        self
    }

    /// The same source with this masking; every built-in rule by default.
    #[must_use]
    pub fn with_redactor(mut self, r: Redactor) -> Self {
        self.redactor = r;
        self
    }

    /// Op `units`: the source's units that the call's token may read.
    fn list(&self, req: &CallRequest, ctx: &CallContext) -> Result<Output, SourceError> {
        let NoParams {} = req.params_as()?;
        Page::new(self.units.iter().filter(|u| ctx.narrow.unit(u)).collect()).into_output()
    }

    /// Op `tail`. The token's scope answers before the source's own list: a unit outside it is `not granted` whether it is
    /// listed or not.
    async fn tail(&self, req: &CallRequest, ctx: &CallContext) -> Result<Output, SourceError> {
        let TailParams { unit, lines, since_s } = req.params_as()?;
        if lines.is_some_and(|n| n == 0 || n > LINES_MAX) {
            return Err(SourceError::InvalidArgument(format!("params: lines is 1 to {LINES_MAX}")));
        }
        if since_s.is_some_and(|n| n == 0 || n > LOOKBACK_MAX_S) {
            return Err(SourceError::InvalidArgument(format!("params: since_s is 1 to {LOOKBACK_MAX_S}")));
        }
        let not_granted = || SourceError::PermissionDenied(NOT_GRANTED.to_string());
        if !ctx.narrow.unit(&unit) {
            return Err(not_granted());
        }
        if !self.units.contains(&unit) {
            return Err(SourceError::InvalidArgument("params: unit is not one of this source's: op units lists them".to_string()));
        }
        let back = ctx.narrow.lookback_for(since_s, LOOKBACK_MAX_S).ok_or_else(not_granted)?;
        let lines = ctx.narrow.lines_for(lines, LINES_DEFAULT).ok_or_else(not_granted)?.min(ctx.limits.max_rows);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let (raw, cut) = ctx.within(self.read(&unit, lines, now.saturating_sub(u64::from(back)))).await?;
        let (records, unread) = records(&raw, cut, &unit);
        self.page(records, cut || unread, ctx.limits).into_output()
    }

    /// The newest `lines` records of `unit` since a unix time, newest first, as `journalctl` prints them, and whether they
    /// were cut at [`RAW_MAX`]. `--reverse`, or an old version prints the oldest ones; `--all`, or a long field is `null`.
    /// The worker's environment holds its credentials: the command gets none of it. Its complaints go to the worker's log.
    async fn read(&self, unit: &str, lines: u32, since: u64) -> Result<(Vec<u8>, bool), SourceError> {
        let failed = || SourceError::Unavailable("journalctl failed".to_string());
        let mut child = Command::new(&self.program[0])
            .args(&self.program[1..])
            .arg(format!("--unit={unit}"))
            .args(["--output=json", "--no-pager", "--quiet", "--all", "--reverse"])
            .arg(format!("--lines={lines}"))
            .arg(format!("--since=@{since}"))
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                tracing::warn!(source = %self.name, unit, "journalctl cannot be run: {e}");
                SourceError::Unavailable("journalctl cannot be run".to_string())
            })?;
        let stdout = child.stdout.take().ok_or_else(failed)?;
        let raw = read_capped(stdout, RAW_MAX).await?;
        if raw.truncated {
            // It is still writing.
            let _ = child.kill().await;
            return Ok((raw.value, true));
        }
        match child.wait().await {
            Ok(status) if status.success() => Ok((raw.value, false)),
            Ok(status) => {
                tracing::warn!(source = %self.name, unit, "journalctl failed: {status}");
                Err(failed())
            }
            Err(e) => {
                tracing::warn!(source = %self.name, unit, "journalctl was not waited for: {e}");
                Err(failed())
            }
        }
    }

    /// The records, oldest first, masked and cut, as many of the newest as the call's limits hold. `truncated` says that
    /// something was cut, not that the journal has older lines.
    fn page(&self, mut records: Vec<Record>, mut truncated: bool, limits: Limits) -> Page<Line> {
        records.reverse();
        let opens_at = block_cut_by(&records);
        let mut pieces = self.redactor.stream();
        let mut lines = Vec::with_capacity(records.len());
        for (i, record) in records.into_iter().enumerate() {
            if opens_at == Some(i) {
                pieces.piece(PEM_OPENS);
            }
            let mut message = pieces.piece(&record.message).into_owned();
            if message.is_empty() {
                continue;
            }
            if message.len() > MESSAGE_CUT {
                let mut end = MESSAGE_CUT;
                while !message.is_char_boundary(end) {
                    end -= 1;
                }
                message.truncate(end);
                message.push_str(LINE_CUT);
                truncated = true;
                // The worker masks every string once more: what it will send is what is measured below.
                message = match self.redactor.redact(&message) {
                    Cow::Borrowed(_) => message,
                    Cow::Owned(masked) => masked,
                };
            }
            lines.push(Line { time: utc_text(record.micros), priority: record.priority, unit: record.unit, message });
        }
        let chunks = u64::from(limits.max_chunks).saturating_mul(wire::CHUNK_MAX as u64);
        let mut room = usize::try_from(limits.max_bytes.min(chunks)).unwrap_or(usize::MAX).saturating_sub(ENVELOPE);
        let mut first = lines.len();
        while first > 0 {
            let len = serde_json::to_vec(&lines[first - 1]).map_or(usize::MAX, |b| b.len().saturating_add(1));
            if len > room {
                truncated = true;
                break;
            }
            room -= len;
            first -= 1;
        }
        let mut page = Page::new(lines.split_off(first));
        page.truncated = truncated;
        page
    }
}

impl DataSource for JournaldSource {
    fn descriptor(&self) -> SourceDescriptor {
        let units = json!({"type": "object", "properties": {}, "additionalProperties": false});
        let tail = json!({
            "type": "object",
            "properties": {
                "unit": {"type": "string", "description": "One of op units' names."},
                "lines": {"type": "integer", "minimum": 1, "maximum": LINES_MAX, "description": "How many, 100 if absent."},
                "since_s": {"type": "integer", "minimum": 1, "maximum": LOOKBACK_MAX_S, "description": "How far back, in seconds: a day if absent."}
            },
            "required": ["unit"],
            "additionalProperties": false
        });
        SourceDescriptor::new(self.name.as_str(), crate::SDK_VERSION, "The host's journal, for the units it lists.")
            .kind(SourceKind::Logs)
            .env(self.env.as_str())
            .sensitivity(self.sensitivity)
            .op(OpDescriptor::new("units", "The units whose journal it reads.").params_schema(units).read_only(true))
            .op(OpDescriptor::new("tail", "The newest lines of one unit, oldest first.").params_schema(tail).read_only(true).max_limits(Limits::DEFAULT))
    }

    fn call<'s, 'f>(&'s self, req: CallRequest, ctx: CallContext) -> BoxFuture<'f, Result<Output, SourceError>>
    where
        's: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            match req.op.as_str() {
                "units" => self.list(&req, &ctx),
                "tail" => self.tail(&req, &ctx).await,
                op => Err(SourceError::NotFound(format!("no op {op}"))),
            }
        })
    }

    fn redactor(&self) -> Redactor {
        self.redactor.clone()
    }

    fn honors_scope(&self) -> bool {
        true
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TailParams {
    unit: String,
    lines: Option<u32>,
    since_s: Option<u32>,
}

/// One line of an answer.
#[derive(Debug, Serialize)]
struct Line {
    time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<u8>,
    unit: String,
    message: String,
}

/// One record that counts.
#[derive(Debug)]
struct Record {
    /// Unix microseconds.
    micros: u64,
    priority: Option<u8>,
    unit: String,
    message: String,
}

/// The four fields read of a record's JSON object; every other one is skipped.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Fields {
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    time: Field,
    #[serde(rename = "PRIORITY")]
    priority: Field,
    #[serde(rename = "_SYSTEMD_UNIT")]
    unit: Field,
    #[serde(rename = "MESSAGE")]
    message: Field,
}

/// A field's value as `journalctl` writes it: a text; an array of numbers, for bytes that are no text; an array of those,
/// for a field that a record holds several times; `null` for one it left out.
#[derive(Default)]
enum Field {
    #[default]
    Absent,
    Byte(u8),
    Bytes(Vec<u8>),
}

impl Field {
    fn text(self) -> Option<String> {
        match self {
            Field::Bytes(b) => Some(String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())),
            Field::Absent | Field::Byte(_) => None,
        }
    }
}

impl<'de> Deserialize<'de> for Field {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Field, D::Error> {
        d.deserialize_any(FieldVisitor)
    }
}

struct FieldVisitor;

impl<'de> Visitor<'de> for FieldVisitor {
    type Value = Field;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a journal field")
    }

    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Field, E> {
        Ok(Field::Bytes(s.as_bytes().to_vec()))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Field, E> {
        Ok(Field::Absent)
    }

    fn visit_u64<E: serde::de::Error>(self, n: u64) -> Result<Field, E> {
        u8::try_from(n).map(Field::Byte).map_err(|_| E::custom("not a byte"))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Field, A::Error> {
        let (mut bytes, mut values) = (Vec::new(), 0);
        while let Some(item) = seq.next_element::<Field>()? {
            match item {
                Field::Absent => {}
                Field::Byte(b) => bytes.push(b),
                Field::Bytes(value) => {
                    if values > 0 {
                        bytes.push(b'\n');
                    }
                    values += 1;
                    bytes.extend_from_slice(&value);
                }
            }
        }
        Ok(Field::Bytes(bytes))
    }
}

/// The records of `raw`, in its order, and whether a line of it was no record. `cut`: `raw` stops inside its last line,
/// which goes. A record without a time or a message is left out, and one that neither `unit` nor systemd logged: `--unit`
/// answers what others say of the unit too.
fn records(raw: &[u8], cut: bool, unit: &str) -> (Vec<Record>, bool) {
    let whole = if cut { raw.iter().rposition(|&b| b == b'\n').map_or(&raw[..0], |end| &raw[..end]) } else { raw };
    let (mut out, mut unread) = (Vec::new(), false);
    for line in whole.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
        // serde would take a struct's fields from an array too.
        let Some(fields) = line.starts_with(b"{").then(|| serde_json::from_slice::<Fields>(line).ok()).flatten() else {
            unread = true;
            continue;
        };
        let (Some(micros), Some(message)) = (fields.time.text().and_then(|t| t.parse().ok()), fields.message.text()) else { continue };
        let Some(from) = fields.unit.text().filter(|u| u == unit || u == SYSTEMD) else { continue };
        let priority = fields.priority.text().and_then(|p| p.parse().ok()).filter(|p| *p <= 7);
        out.push(Record { micros, priority, unit: from, message });
    }
    (out, unread)
}

/// The record from which the window, whose first marker line is an END, is the rest of a PEM block that began before it: the
/// first of the records right before that END which hold nothing but a block's body. A block whose END is not logged yet
/// cannot be told from other text.
fn block_cut_by(records: &[Record]) -> Option<usize> {
    let inside = |text: &str| {
        let mut probe = Redactor::only(&[Rule::Pem]).stream();
        probe.piece(PEM_OPENS);
        probe.piece(text).into_owned()
    };
    for (i, message) in records.iter().map(|r| r.message.as_str()).enumerate() {
        let end = match (message.find(PEM_BEGIN), message.find(PEM_END)) {
            (None, None) => continue,
            (Some(_), None) => return None,
            (Some(begin), Some(end)) if begin < end => return None,
            (_, Some(end)) => &message[end..],
        };
        // Else the marker is not whole, and ends nothing.
        if inside(end) != Rule::Pem.apply(end) {
            return Some(records[..i].iter().rposition(|r| !inside(&r.message).is_empty()).map_or(0, |last| last + 1));
        }
    }
    None
}

/// `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
fn utc_text(micros: u64) -> String {
    let (seconds, fraction) = (micros / 1_000_000, micros % 1_000_000);
    let (year, month, day) = crate::policy::civil_from_days(i64::try_from(seconds / 86_400).unwrap_or(0));
    let s = seconds % 86_400;
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{fraction:06}Z", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_env_source::scope::Narrow;
    use ai_env_source::testkit::temp::temp_secret;
    use ai_env_source::testkit::{assert_conforms, context};
    use ai_env_source::{Body, Cancel};
    use serde_json::Value;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;

    const UNIT: &str = "app.service";
    const OTHER: &str = "shop.timer";
    /// 2027-01-15T08:00:00Z in microseconds.
    const T0: u64 = 1_800_000_000_000_000;

    /// A script's end that comes only once `go` is there: a command that nobody ended writes `later` then.
    const WAITS: &str = "while [ ! -e \"$d/go\" ]; do /bin/sleep 0.05; done\n: > \"$d/later\"";

    /// A directory with a script that stands in for `journalctl`: it writes down its arguments, its environment and its
    /// stdin, then does what `then` says. The journal of the machine that runs the tests is never read.
    struct Fake {
        dir: TempDir,
    }

    impl Fake {
        fn new(then: &str) -> Fake {
            let dir = tempfile::tempdir().expect("a directory");
            let d = dir.path().display();
            let script = format!("d='{d}'\nprintf '%s\\n' \"$@\" > \"$d/argv\"\n/usr/bin/env > \"$d/env\"\n/bin/cat > \"$d/stdin\"\n: > \"$d/ran\"\n{then}\n");
            fs::write(dir.path().join("script"), script).expect("the script");
            Fake { dir }
        }

        /// One that prints these lines.
        fn printing(lines: &[String]) -> Fake {
            let fake = Fake::new("exec /bin/cat \"$d/out\"");
            fs::write(fake.at("out"), lines.iter().map(|l| format!("{l}\n")).collect::<String>()).expect("its output");
            fake
        }

        fn at(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn ran(&self) -> bool {
            self.at("ran").exists()
        }

        /// Whether a script that [`WAITS`] was ended.
        async fn never_goes_on(&self) {
            fs::write(self.at("go"), "").expect("go");
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!self.at("later").exists(), "the command still ran");
        }

        fn source(&self) -> JournaldSource {
            let mut source = JournaldSource::new("example-journal", vec![UNIT.into(), OTHER.into()]).expect("a source");
            source.program = vec!["/bin/sh".into(), self.at("script").display().to_string()];
            source
        }
    }

    fn ctx(limits: Limits) -> CallContext {
        context("example-journal", limits, Duration::from_secs(60))
    }

    async fn ask(source: &JournaldSource, op: &str, params: Value, ctx: CallContext) -> Result<(Value, bool), SourceError> {
        let (body, truncated) = source.call(CallRequest::new(op, params), ctx).await?.into_parts();
        let Body::Json(page) = body else { panic!("not JSON") };
        assert_eq!(page["truncated"], truncated, "the page and its output say the same");
        Ok((page["items"].clone(), truncated))
    }

    async fn tail(source: &JournaldSource) -> (Value, bool) {
        ask(source, "tail", json!({ "unit": UNIT }), ctx(Limits::DEFAULT)).await.expect("answers")
    }

    fn record(n: u64, unit: &str, message: impl Into<Value>) -> String {
        json!({"__REALTIME_TIMESTAMP": (T0 + n).to_string(), "PRIORITY": "6", "_SYSTEMD_UNIT": unit, "MESSAGE": message.into(), "_CMDLINE": "planted"}).to_string()
    }

    fn messages(items: &Value) -> Vec<&str> {
        items.as_array().expect("items").iter().map(|i| i["message"].as_str().expect("a message")).collect()
    }

    /// J-T420: the whole command, with nothing of the worker's environment and nothing to read.
    #[tokio::test]
    async fn journalctl_gets_these_arguments_and_nothing_else() {
        let fake = Fake::printing(&[]);
        let now = || SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
        let before = now();
        let (items, truncated) = ask(&fake.source(), "tail", json!({"unit": UNIT, "lines": 7, "since_s": 60}), ctx(Limits::DEFAULT)).await.expect("answers");
        let after = now();
        assert_eq!((items, truncated), (json!([]), false));
        let argv = fs::read_to_string(fake.at("argv")).expect("its arguments");
        let argv: Vec<&str> = argv.lines().collect();
        assert_eq!(argv[..7], ["--unit=app.service", "--output=json", "--no-pager", "--quiet", "--all", "--reverse", "--lines=7"]);
        let since: u64 = argv[7].strip_prefix("--since=@").and_then(|t| t.parse().ok()).expect("a unix time");
        assert!((before - 60..=after - 60).contains(&since) && argv.len() == 8, "{argv:?}");
        // The shell's own variables are all there is.
        let env = fs::read_to_string(fake.at("env")).expect("its environment");
        assert!(std::env::vars_os().count() > 0);
        assert!(env.lines().all(|l| ["PWD=", "OLDPWD=", "SHLVL=", "_="].iter().any(|own| l.starts_with(own))), "{env}");
        assert_eq!(fs::read(fake.at("stdin")).expect("its stdin"), b"");
        assert_eq!(JournaldSource::new("example-journal", vec![UNIT.into()]).expect("a source").program, ["/usr/bin/journalctl"]);
    }

    /// J-T421: the units a source takes, and the calls it refuses before it runs anything.
    #[tokio::test]
    async fn a_refused_unit_or_call_runs_nothing() {
        let new = |units: &[&str]| JournaldSource::new("example-journal", units.iter().map(|u| u.to_string()).collect()).expect_err("refused").to_string();
        let many: Vec<String> = (0..65).map(|i| format!("app{i}.service")).collect();
        assert!(JournaldSource::new("example-journal", many[..64].to_vec()).is_ok());
        assert_eq!((new(&[]), JournaldSource::new("example-journal", many).expect_err("65").to_string()), ("units: 1 to 64 names".into(), "units: 1 to 64 names".into()));
        assert_eq!(new(&[UNIT, OTHER, UNIT]), "units[2]: twice");
        for bad in ["app", ".service", "*.service", "app?.service", "-app.service", "system.slice", "app.service ", "a/b.service", ""] {
            assert_eq!(new(&[UNIT, bad]), "units[1]: a full unit name with its type, such as name.service", "{bad:?}");
        }

        let fake = Fake::printing(&[]);
        let source = fake.source();
        let only = |n: Narrow| ctx(Limits::DEFAULT).narrowed(n);
        let to_app = || Narrow { units: Some(vec![UNIT.into()]), ..Narrow::default() };
        let invalid = |m: &str| SourceError::InvalidArgument(m.into());
        let not_granted = || SourceError::PermissionDenied("not granted".into());
        assert_eq!(ask(&source, "purge", json!({}), ctx(Limits::DEFAULT)).await, Err(SourceError::NotFound("no op purge".into())));
        for (op, params) in [("units", json!({"all": true})), ("tail", json!({})), ("tail", json!({"unit": UNIT, "grep": "x"})), ("tail", json!({"unit": UNIT, "lines": -1}))] {
            assert!(matches!(ask(&source, op, params.clone(), ctx(Limits::DEFAULT)).await, Err(SourceError::InvalidArgument(m)) if m.starts_with("params: ")), "{params}");
        }
        // The ranges, then the scope, then the source's own units.
        for n in [0, 1001] {
            assert_eq!(ask(&source, "tail", json!({"unit": "planted", "lines": n, "since_s": 0}), only(to_app())).await, Err(invalid("params: lines is 1 to 1000")));
        }
        for n in [0, 86_401] {
            assert_eq!(ask(&source, "tail", json!({"unit": "planted", "since_s": n}), only(to_app())).await, Err(invalid("params: since_s is 1 to 86400")));
        }
        for unit in [OTHER, "planted.service", "app.service\n", "app*"] {
            assert_eq!(ask(&source, "tail", json!({ "unit": unit }), only(to_app())).await, Err(not_granted()), "{unit:?}");
        }
        for unit in ["planted.service", "app.service\n", "app*", "--file=x.service", ""] {
            let own = invalid("params: unit is not one of this source's: op units lists them");
            assert_eq!(ask(&source, "tail", json!({ "unit": unit }), ctx(Limits::DEFAULT)).await, Err(own), "{unit:?}");
        }
        let held = || only(Narrow { lines: Some(20), lookback_s: Some(600), ..Narrow::default() });
        assert_eq!(ask(&source, "tail", json!({"unit": UNIT, "lines": 21}), held()).await, Err(not_granted()));
        assert_eq!(ask(&source, "tail", json!({"unit": UNIT, "since_s": 601}), held()).await, Err(not_granted()));
        assert!(!fake.ran(), "no refusal runs journalctl");
    }

    /// J-T422: a token's scope: the units it lists, and the amounts asked for less, for nothing, for the most.
    #[tokio::test]
    async fn a_scope_narrows_the_units_and_the_amounts() {
        let fake = Fake::printing(&[]);
        let source = fake.source();
        let names = |narrow: Narrow| ask(&source, "units", json!({}), ctx(Limits::DEFAULT).narrowed(narrow));
        assert_eq!(names(Narrow::default()).await, Ok((json!([UNIT, OTHER]), false)));
        assert_eq!(names(Narrow { units: Some(vec![OTHER.into(), "planted.service".into()]), ..Narrow::default() }).await, Ok((json!([OTHER]), false)));
        assert!(!fake.ran(), "the list needs no journalctl");

        let held = Narrow { units: Some(vec![UNIT.into()]), lines: Some(20), lookback_s: Some(600), ..Narrow::default() };
        let rows = |n: u32| Limits::DEFAULT.with_max_rows(n);
        for (narrow, asked, limits, lines, back) in [
            (Narrow::default(), json!({}), Limits::DEFAULT, 100, 86_400),
            (Narrow::default(), json!({"lines": 1000, "since_s": 86_400}), Limits::DEFAULT, 1000, 86_400),
            (Narrow::default(), json!({"lines": 1000}), rows(3), 3, 86_400),
            (held.clone(), json!({}), Limits::DEFAULT, 20, 600),
            (held.clone(), json!({"lines": 5, "since_s": 60}), Limits::DEFAULT, 5, 60),
            (held, json!({"lines": 20, "since_s": 600}), Limits::DEFAULT, 20, 600),
        ] {
            let mut params = asked.clone();
            params["unit"] = UNIT.into();
            let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
            ask(&source, "tail", params, ctx(limits).narrowed(narrow)).await.expect("answers");
            let argv = fs::read_to_string(fake.at("argv")).expect("its arguments");
            assert!(argv.contains(&format!("--lines={lines}\n")), "{asked}: {argv}");
            let since: u64 = argv.trim_end().rsplit_once('@').and_then(|(_, t)| t.parse().ok()).expect("a time");
            assert!(since >= now - back && since <= now - back + 60, "{asked}: {argv}");
        }
    }

    /// J-T423: four fields of a record come out, in each form that journalctl writes; nobody else's record does.
    #[tokio::test]
    async fn a_line_holds_a_records_time_priority_unit_and_message_alone() {
        let bytes: Vec<u8> = b"caf\xc3\xa9 \xff".to_vec();
        let lines = [
            record(9, UNIT, "newest"),
            record(8, UNIT, bytes),
            record(7, UNIT, json!(["one", null, "two", [51, 33]])),
            record(6, UNIT, Value::Null),
            json!({"__REALTIME_TIMESTAMP": T0.to_string(), "_SYSTEMD_UNIT": UNIT}).to_string(),
            json!({"_SYSTEMD_UNIT": UNIT, "MESSAGE": "planted: no time"}).to_string(),
            record(5, "planted.service", "planted: another unit"),
            json!({"__REALTIME_TIMESTAMP": T0.to_string(), "MESSAGE": "planted: no unit"}).to_string(),
            record(4, "init.scope", "Started app.service."),
            json!({"__REALTIME_TIMESTAMP": (T0 + 1_234_567).to_string(), "PRIORITY": "9", "_SYSTEMD_UNIT": UNIT, "MESSAGE": ""}).to_string(),
            json!({"__REALTIME_TIMESTAMP": (T0 + 1_234_567).to_string(), "PRIORITY": "9", "_SYSTEMD_UNIT": UNIT, "MESSAGE": "no such priority"}).to_string(),
        ];
        let (items, truncated) = tail(&Fake::printing(&lines).source()).await;
        let line = |time: &str, unit: &str, message: &str| json!({"time": format!("2027-01-15T08:00:{time}Z"), "priority": 6, "unit": unit, "message": message});
        assert_eq!(
            items,
            json!([
                {"time": "2027-01-15T08:00:01.234567Z", "unit": UNIT, "message": "no such priority"},
                line("00.000004", "init.scope", "Started app.service."),
                line("00.000007", UNIT, "one\ntwo\n3!"),
                line("00.000008", UNIT, "caf\u{e9} \u{fffd}"),
                line("00.000009", UNIT, "newest"),
            ])
        );
        assert!(!truncated);

        // A line that is no record is left out, and said.
        for odd in ["planted", "[]", r#"{"MESSAGE":true}"#, r#"{"MESSAGE":[300]}"#] {
            let (items, truncated) = tail(&Fake::printing(&[record(1, UNIT, "a line"), odd.to_string()]).source()).await;
            assert_eq!((messages(&items), truncated), (vec!["a line"], true), "{odd}");
        }
    }

    /// J-T424: masked before it is cut, and over the lines of one block, wherever the window starts.
    #[tokio::test]
    async fn a_credential_is_masked_across_a_cut_and_across_lines() {
        // The token's first four characters stand before the cut: cut first, they would be too short to be masked.
        let long = format!("{} Bearer {} {}", "x".repeat(MESSAGE_CUT - 12), temp_secret("journal"), "y".repeat(100));
        let (items, truncated) = tail(&Fake::printing(&[record(1, UNIT, long.as_str())]).source()).await;
        let masked = Redactor::new().redact(&long).into_owned();
        assert!(truncated && !masked.contains("jour") && long[..MESSAGE_CUT].ends_with(" jour"));
        assert_eq!(messages(&items), [format!("{}{LINE_CUT}", &masked[..MESSAGE_CUT])]);
        let exact = "z".repeat(MESSAGE_CUT);
        let (items, truncated) = tail(&Fake::printing(&[record(1, UNIT, exact.as_str())]).source()).await;
        assert_eq!((messages(&items), truncated), (vec![exact.as_str()], false));

        let (body, end) = ("QUJD".repeat(16), PEM_OPENS.replace("BEGIN", "END"));
        let (begin, end) = (PEM_OPENS, end.as_str());
        let shown = |lines: Vec<String>| async move {
            let newest_first: Vec<String> = lines.iter().enumerate().rev().map(|(i, m)| record(i as u64, UNIT, m.as_str())).collect();
            let (items, _) = tail(&Fake::printing(&newest_first).source()).await;
            messages(&items).into_iter().map(str::to_string).collect::<Vec<_>>()
        };
        let lines = |list: &[&str]| list.iter().map(|l| l.to_string()).collect::<Vec<_>>();
        assert_eq!(shown(lines(&["start", begin, &body, end, "done"])).await, ["start", "[redacted:pem]", "done"]);
        // The window starts inside a block: its body goes, up to the last line before it that is something else.
        assert_eq!(shown(lines(&[&body, &body, end, "done"])).await, ["done"]);
        assert_eq!(shown(lines(&["read the key:", &body, &format!("{end} loaded"), "done"])).await, ["read the key:", " loaded", "done"]);
        // And another block that begins in the END's own line.
        let both = format!("{end}{begin}");
        assert_eq!(shown(lines(&[&body, &both, &body, end, "done"])).await, ["[redacted:pem]", "done"]);
        // Words alone are no block's body once no END follows, nor before a BEGIN.
        assert_eq!(shown(lines(&["ready", begin, &body, end])).await, ["ready", "[redacted:pem]"]);
        assert_eq!(shown(lines(&["ready", "steady"])).await, ["ready", "steady"]);
        assert_eq!(shown(lines(&["ready", "-----END of it"])).await, ["ready", "-----END of it"]);
    }

    /// J-T425: the newest lines are the ones kept, within the call's bytes and within what is read of journalctl.
    #[tokio::test]
    async fn the_newest_lines_fit_the_calls_limits() {
        let lines: Vec<String> = (0..50u64).rev().map(|n| record(n, UNIT, format!("line {n:02} \"{}\"", "w".repeat(80)))).collect();
        let source = Fake::printing(&lines);
        let (all, truncated) = tail(&source.source()).await;
        assert!(!truncated && messages(&all).len() == 50 && messages(&all)[0].starts_with("line 00"));
        for max in [0, 63, 64, 500, 2_000] {
            let limits = Limits::DEFAULT.with_max_bytes(max);
            let out = source.source().call(CallRequest::new("tail", json!({ "unit": UNIT })), ctx(limits)).await.expect("answers");
            let Body::Json(page) = out.body() else { panic!("not JSON") };
            let size = serde_json::to_vec(page).expect("json").len() as u64;
            let kept = messages(&page["items"]);
            assert!(out.is_truncated() && size <= max.max(ENVELOPE as u64), "{size} of {max}");
            assert!(kept.last().is_none_or(|l| l.starts_with("line 49")) && (max < 500) == kept.is_empty(), "{max}: {kept:?}");
        }
        let chunks = Limits::DEFAULT.with_max_chunks(1);
        assert!(!ask(&source.source(), "tail", json!({ "unit": UNIT }), ctx(chunks)).await.expect("answers").1, "50 lines fit one chunk");

        // Over what is read: the oldest go, the last line that was read in part too, and the command is not waited for.
        let big: Vec<String> = (0..1_100u64).rev().map(|n| record(n, UNIT, format!("{n:04}{}", "v".repeat(4_000)))).collect();
        let fake = Fake::new(&format!("/bin/cat \"$d/out\"\n{WAITS}"));
        fs::write(fake.at("out"), big.iter().map(|l| format!("{l}\n")).collect::<String>()).expect("its output");
        let wide = Limits::new(16 << 20, 1_000, 256);
        let (items, truncated) = ask(&fake.source(), "tail", json!({"unit": UNIT, "lines": 1000}), ctx(wide)).await.expect("answers");
        let kept = messages(&items);
        assert!(truncated && kept.len() > 1_000 && kept.len() < 1_100 && kept.last().is_some_and(|l| l.starts_with("1099")), "{}", kept.len());
        fake.never_goes_on().await;
    }

    /// J-T426: what goes wrong is `unavailable`, without a word of the host's; a cancel and a deadline end the command.
    #[tokio::test]
    async fn a_failed_or_late_journalctl_is_ended_and_says_little() {
        let failed = Fake::new("echo 'planted: no permission' >&2; echo '{}'; exit 1");
        let params = json!({ "unit": UNIT });
        assert_eq!(ask(&failed.source(), "tail", params.clone(), ctx(Limits::DEFAULT)).await, Err(SourceError::Unavailable("journalctl failed".into())));
        let mut absent = failed.source();
        absent.program = vec![failed.at("absent").display().to_string()];
        assert_eq!(ask(&absent, "tail", params.clone(), ctx(Limits::DEFAULT)).await, Err(SourceError::Unavailable("journalctl cannot be run".into())));

        for cancelled in [true, false] {
            let fake = Fake::new(WAITS);
            let source = fake.source();
            let ctx = context("example-journal", Limits::DEFAULT, Duration::from_secs(if cancelled { 60 } else { 1 }));
            let cancel: Cancel = ctx.cancel.clone();
            let (answer, ()) = tokio::join!(ask(&source, "tail", params.clone(), ctx), async {
                while cancelled && !fake.ran() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                if cancelled {
                    cancel.cancel();
                }
            });
            assert_eq!(answer, Err(if cancelled { SourceError::Cancelled } else { SourceError::DeadlineExceeded }));
            fake.never_goes_on().await;
        }
    }

    /// J-T427, and what the relay's catalog shows of it.
    #[tokio::test]
    async fn the_source_conforms_and_honors_a_scope() {
        let fake = Fake::printing(&[]);
        let source = fake.source().with_env("test").with_sensitivity(Sensitivity::Restricted).with_redactor(Redactor::only(&[Rule::Pem]));
        let d = source.descriptor();
        assert_eq!((d.kind, d.env.as_str(), d.sensitivity, d.version.as_str()), (SourceKind::Logs, "test", Sensitivity::Restricted, crate::SDK_VERSION));
        assert!(source.honors_scope() && d.ops.iter().all(|op| op.read_only && op.examples.is_empty()));
        assert!(!format!("{d:?}").contains("app.service"), "the catalog names no unit");
        assert_eq!(source.redactor().rules(), [Rule::Pem]);
        assert_conforms(Arc::new(source)).await;
    }
}
