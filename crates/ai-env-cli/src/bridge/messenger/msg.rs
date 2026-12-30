//! `ai-env msg`: the messenger for an agent whose program runs on this computer. The four tools as commands and as a tool
//! server, and `wait`, which ends when a message has come. It needs the agent's token and `relay.json`: no AWS call, no
//! Touch ID, no question.
//!
//! Exit codes: 0; 1 a refusal, with the reason in the tool's JSON, or on stderr for `wait` and for what is missing here;
//! 2 wrong arguments; 3 another program listens for this name.
use super::client::{Client, Failure, Listener};
use super::envelope;
use super::here::Here;
use super::mcp;
use super::paths::Folder;
use super::tools::{handed, report_end, sentence, Desk, How};
use crate::bridge::registry::{ensure_private_dir, read_regular_file, remove_if_present};
use crate::bridge::relay::cli::runtime;
use crate::cli::MsgCmd;
use crate::errors::{CliError, Result};
use crate::outln;
use crate::store::Keystore;
use crate::wire::time::{rfc3339_utc, unix_now};
use ai_env_messenger::limits::TEXT_MAX;
use ai_env_messenger::wire::{Code, Delivery, Event, NewMessage, State};
use ai_env_worker::globs::valid_uuid;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;
use tokio::time::{sleep, timeout, timeout_at, Instant};

/// A token that ends within this many seconds is worth a line.
const SOON_S: u64 = 86_400;
/// The pause before a report is made again that did not go through, on top of the client's own tries.
const PAUSE: Duration = Duration::from_secs(10);
/// How long `wait` asks for the number of the other messages, which is not worth more.
const COUNT_LIMIT: Duration = Duration::from_secs(10);

/// `ai-env msg --as NAME …`.
pub fn main(store: &Keystore, name: Option<&str>, cmd: MsgCmd) -> Result<()> {
    let name = name.ok_or_else(|| CliError::Usage("msg: which agent is this? Say it with --as NAME or AI_ENV_MESSENGER_NAME".to_string()))?;
    let name = super::agent_name("msg --as", name)?;
    let folder = Folder::of(store);
    let failed = |failure: Failure| CliError::Msg(format!("msg: {}", sentence(&failure)));
    let client = folder.client(name).map_err(failed)?;
    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| CliError::Msg("msg: HOME is not set".to_string()))?;
    let at = std::env::current_dir().map_err(|e| CliError::Msg(format!("msg: the current folder: {e}")))?;
    let place = Here::new(name, &home, &at).map_err(failed)?;
    let agent = Agent { desk: Desk::new(client, Rc::new(place), How::Asked), name, at, unsent: folder.unsent(), folder };
    let runtime = runtime()?;
    let end = runtime.block_on(agent.run(cmd));
    // A read of standard input that never ends does not hold the program here.
    runtime.shutdown_background();
    end
}

struct Agent<'a> {
    desk: Desk,
    name: &'a str,
    /// The folder where it was started.
    at: PathBuf,
    folder: Folder,
    unsent: PathBuf,
}

/// `unsent/ID.json`.
#[derive(Serialize, Deserialize)]
struct Unsent {
    #[serde(rename = "as")]
    name: String,
    message: NewMessage,
}

impl Agent<'_> {
    async fn run(&self, cmd: MsgCmd) -> Result<()> {
        match cmd {
            MsgCmd::Send { again: Some(id), .. } => self.send_again(&id).await,
            MsgCmd::Send { to, kind, file, reply_to, text, again: None } => {
                if text.is_none() && file.is_empty() {
                    return Err(CliError::Usage("msg send: there is nothing to send: give TEXT, - for standard input, or --file".to_string()));
                }
                let text = if text.as_deref() == Some("-") { read_text(std::io::stdin().lock())? } else { text.unwrap_or_default() };
                let files = file.iter().map(|path| self.path(path)).collect::<Result<Vec<_>>>()?;
                self.send(json!({"to": to, "text": text, "kind": kind, "files": files, "reply_to": reply_to})).await
            }
            MsgCmd::Read { number, done, failed } => self.tool("read", json!({"number": number, "done": done, "failed": failed})).await,
            MsgCmd::Get { number, file } => self.tool("get", json!({"number": number, "file": file})).await,
            MsgCmd::Status { number } => self.tool("status", json!({"number": number})).await,
            MsgCmd::Wait { done, failed, timeout } => {
                let end = self.wait(&done, &failed, timeout).await;
                self.tell_of_the_end();
                end
            }
            MsgCmd::Mcp => {
                self.tell_of_the_end();
                Ok(mcp::serve(&self.desk, self.name, tokio::io::stdin(), tokio::io::stdout()).await?)
            }
        }
    }

    /// A path of the command line starts in the current folder, also when that lies deeper in the project.
    fn path(&self, path: &Path) -> Result<String> {
        self.at.join(path).to_str().map(str::to_string).ok_or_else(|| CliError::Usage(format!("msg send: {}: this path is not UTF-8", path.display())))
    }

    async fn tool(&self, name: &str, args: Value) -> Result<()> {
        let said = self.desk.call(name, &args).await;
        self.end(&said.text, said.refused)
    }

    fn end(&self, answer: &str, refused: bool) -> Result<()> {
        outln!("{answer}");
        self.tell_of_the_end();
        if refused { Err(CliError::Exit(1)) } else { Ok(()) }
    }

    /// The owner needs a day to renew a token.
    fn tell_of_the_end(&self) {
        let now = unix_now();
        if let Some(end) = self.desk.client.claims().ok().map(|c| c.exp).filter(|exp| (now..now.saturating_add(SOON_S)).contains(exp)) {
            note(&format!("the token of `{}` ends at {}: the owner renews it with ai-env messenger tokens", self.name, rfc3339_utc(end)));
        }
    }

    // ---- send -----------------------------------------------------------------------------------

    async fn send(&self, args: Value) -> Result<()> {
        let said = self.desk.call("send", &args).await;
        if let Some(message) = said.refused.then(|| open_id(&said.text)).flatten().and_then(|id| self.desk.kept(&id)) {
            let id = message.id.clone();
            match self.keep(message) {
                Ok(()) => note(&format!("to repeat it: ai-env msg --as {} send --again {id}", self.name)),
                Err(e) => note(&format!("this message could not be kept, so --again does not know it: {e}")),
            }
        }
        self.end(&said.text, said.refused)
    }

    async fn send_again(&self, id: &str) -> Result<()> {
        if let Some(message) = self.unsent(id)? {
            self.desk.keep(message);
        }
        let said = self.desk.call("send", &json!({"again": id})).await;
        if open_id(&said.text).is_none() {
            if let Some(path) = self.unsent_path(id) {
                remove_if_present(&path)?;
            }
        }
        self.end(&said.text, said.refused)
    }

    fn unsent_path(&self, id: &str) -> Option<PathBuf> {
        valid_uuid(id).then(|| self.unsent.join(format!("{id}.json")))
    }

    /// The kept message of this id, when this agent wrote it.
    fn unsent(&self, id: &str) -> Result<Option<NewMessage>> {
        let Some(path) = self.unsent_path(id) else { return Ok(None) };
        let Some(text) = read_regular_file(&path)? else { return Ok(None) };
        let kept: Unsent = serde_json::from_str(&text).map_err(|_| CliError::Msg(format!("msg send: {} holds no message", path.display())))?;
        Ok((kept.name == self.name && kept.message.id == id).then_some(kept.message))
    }

    fn keep(&self, message: NewMessage) -> Result<()> {
        let Some(path) = self.unsent_path(&message.id) else { return Ok(()) };
        ensure_private_dir(&self.unsent)?;
        let text = serde_json::to_string(&Unsent { name: self.name.to_string(), message }).map_err(|e| CliError::Msg(e.to_string()))?;
        self.folder.write(&path, &text)
    }

    // ---- wait -----------------------------------------------------------------------------------

    async fn wait(&self, done: &[u64], failed: &[u64], seconds: Option<u64>) -> Result<()> {
        let (client, name) = (&self.desk.client, self.name);
        // A time that no clock reaches is no limit.
        let until = seconds.and_then(|s| Instant::now().checked_add(Duration::from_secs(s)));
        let refused = |failure: Failure| CliError::Msg(format!("msg wait: {}", sentence(&failure)));
        match within(until, report_ends(client, done, failed)).await {
            Some(reported) => reported.map_err(refused)?,
            None => return Err(refused(Failure::here("the relay did not take the report in this time: give the same numbers with the next wait"))),
        }
        let mut listener = client.listen();
        let message = match within(until, next(client, &mut listener)).await {
            Some(Ok(message)) => message,
            Some(Err(failure)) if failure.code == Some(Code::Elsewhere) => {
                note(&format!("msg wait: another program listens for the messages of `{name}` now, and only one can. Do not start this one again while the other one is needed"));
                return Err(CliError::Exit(3));
            }
            Some(Err(failure)) => return Err(refused(failure)),
            None => {
                if let Some(trouble) = listener.trouble() {
                    note(&format!("msg wait: there is no connection to the relay at the moment: {trouble}"));
                }
                outln!("{}", json!({"messages": []}));
                return Ok(());
            }
        };
        let n = message.number;
        let others = timeout(COUNT_LIMIT, client.waiting()).await.ok().and_then(|heads| heads.ok()).map(|heads| heads.iter().filter(|head| head.number != n).count());
        let more = match others {
            Some(0) => " No other message waits.".to_string(),
            Some(1) => " 1 more message waits.".to_string(),
            Some(more) => format!(" {more} more messages wait."),
            None => String::new(),
        };
        outln!("{}", envelope::of(&message));
        outln!("Next: ai-env msg --as {name} wait --done {n} (when the work on message {n} has ended; with --failed {n} instead if it could not be done; without either it comes again).{more}");
        Ok(())
    }
}

/// The id with which a send can be repeated, when `answer` names one.
fn open_id(answer: &str) -> Option<String> {
    serde_json::from_str::<Value>(answer).ok()?.get("again")?.as_str().map(str::to_string)
}

/// A line on stderr, which nobody has to read.
fn note(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "ai-env: {line}");
}

/// The text on standard input, as it is. One that is too long is not read to its end: it is refused anyway.
fn read_text(input: impl std::io::Read) -> Result<String> {
    let mut text = Vec::new();
    input.take(TEXT_MAX as u64 + 1).read_to_end(&mut text)?;
    if text.len() > TEXT_MAX {
        return Ok(String::from_utf8_lossy(&text).into_owned());
    }
    String::from_utf8(text).map_err(|_| CliError::Msg("msg send: the text on standard input is not UTF-8: send it as a file".to_string()))
}

/// `work`'s end, or `None` when `until` comes first.
async fn within<T>(until: Option<Instant>, work: impl Future<Output = T>) -> Option<T> {
    match until {
        Some(until) => timeout_at(until, work).await.ok(),
        None => Some(work.await),
    }
}

/// `step` again and again, until it goes through or is refused for good: a relay that is away, starts anew or is switched
/// off is waited for, as the listener does.
async fn patiently<T, F: Future<Output = std::result::Result<T, Failure>>>(client: &Client, mut step: impl FnMut() -> F) -> std::result::Result<T, Failure> {
    let passes = |failure: &Failure| failure.code.is_none_or(|code| code.passes() || matches!(code, Code::Off | Code::Unknown));
    loop {
        match step().await {
            // Without a token here nothing passes.
            Err(failure) if passes(&failure) && client.claims().is_ok() => sleep(PAUSE).await,
            end => return end,
        }
    }
}

async fn report_ends(client: &Client, done: &[u64], failed: &[u64]) -> std::result::Result<(), Failure> {
    for (numbers, end) in [(done, State::Confirmed), (failed, State::Failed)] {
        for n in numbers {
            patiently(client, || report_end(client, *n, end)).await?;
        }
    }
    Ok(())
}

/// The next message that is not at its end. The relay knows that it was handed over before anybody sees it.
async fn next(client: &Client, listener: &mut Listener) -> std::result::Result<Delivery, Failure> {
    loop {
        let Event::Message(message) = listener.next().await? else { continue };
        let over = message.state.is_some_and(State::is_final);
        if !over && patiently(client, || handed(client, message.number)).await? {
            return Ok(message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::stand_in::server::{json as answer, refusal, Answer};
    use super::super::tools::rig::{bench, stored, Bench};
    use super::*;
    use crate::temp_values::random_uuid;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    /// The agent `lead` at the desk of `bench`, its folder in `dir`.
    fn agent(bench: Bench, dir: &Path) -> (Agent<'static>, Bench) {
        let folder = Folder::at(dir);
        let desk = Desk::new(bench.desk.client.clone(), bench.shelf.clone(), How::Asked);
        (Agent { desk, name: "lead", at: PathBuf::from("/p"), unsent: folder.unsent(), folder }, bench)
    }

    fn code(end: Result<()>) -> i32 {
        end.err().map_or(0, |e| e.exit_code())
    }

    /// The relay takes the message and says nothing; the clock then jumps over the minute of tries.
    #[tokio::test]
    async fn a_send_of_unknown_fate_is_kept_until_again_has_an_answer() {
        let dir = tempfile::tempdir().unwrap();
        let silent = Arc::new(AtomicBool::new(true));
        let bench = bench(How::Asked, BTreeMap::new(), {
            let silent = silent.clone();
            move |_, _| if silent.load(Ordering::SeqCst) { Answer::Silent } else { stored(9) }
        })
        .await;
        let (agent, bench) = agent(bench, dir.path());
        let there = async {
            while bench.sent().is_empty() {
                sleep(Duration::from_millis(5)).await;
            }
            tokio::time::pause();
        };
        let (end, ()) = tokio::join!(agent.send(json!({"to": ["vm-1"], "text": "x"})), there);
        tokio::time::resume();
        assert_eq!(code(end), 1);
        let first = bench.sent()[0].clone();
        let path = dir.path().join("unsent").join(format!("{}.json", first.id));
        let kept: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(kept, json!({"as": "lead", "message": first}));
        assert_eq!((path.metadata().unwrap().permissions().mode() & 0o777, path.parent().unwrap().metadata().unwrap().permissions().mode() & 0o777), (0o600, 0o700));
        // The command is another process: nothing but the file knows it.
        let (again, bench) = self::agent(bench, dir.path());
        silent.store(false, Ordering::SeqCst);
        assert_eq!(code(again.send_again(&first.id).await), 0);
        assert_eq!(bench.sent().last(), Some(&first));
        assert!(!path.exists());
        assert_eq!(code(again.unsent(&first.id).map(|kept| assert!(kept.is_none()))), 0);
    }

    #[tokio::test]
    async fn a_kept_message_goes_out_only_for_the_agent_that_wrote_it_and_its_id_is_no_path() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, bench) = agent(bench(How::Asked, BTreeMap::new(), |_, asked| panic!("{}", asked.line)).await, dir.path());
        let id = random_uuid();
        let message = NewMessage { id: id.clone(), to: vec!["vm-1".into()], kind: ai_env_messenger::wire::Kind::Text, text: "x".into(), reply_to: None, files: vec![] };
        agent.keep(message).unwrap();
        assert!(agent.unsent(&id).unwrap().is_some());
        let other = Agent { name: "vm-1", desk: Desk::new(bench.desk.client.clone(), bench.shelf.clone(), How::Asked), at: "/".into(), unsent: agent.unsent.clone(), folder: agent.folder.clone() };
        assert!(other.unsent(&id).unwrap().is_none());
        // It would be read, and taken away as answered, if an id could lead to it.
        std::fs::copy(agent.unsent_path(&id).unwrap(), dir.path().join("state.json")).unwrap();
        for id in ["../state", "", "/etc/hosts", &random_uuid()] {
            assert_eq!(code(agent.send_again(id).await), 1, "{id}");
        }
        assert!(dir.path().join("state.json").exists() && agent.unsent(&id).unwrap().is_some());
        std::fs::write(agent.unsent_path(&id).unwrap(), "{").unwrap();
        assert!(agent.send_again(&id).await.unwrap_err().to_string().contains("holds no message"));
    }

    // ---- wait -----------------------------------------------------------------------------------

    /// A relay that starts anew, a network that is gone, a messenger that is off: for hours, if need be.
    #[tokio::test(start_paused = true)]
    async fn a_report_is_made_until_it_goes_through() {
        let bench = bench(How::Asked, BTreeMap::new(), |_, asked| panic!("{}", asked.line)).await;
        let (start, tries) = (Instant::now(), AtomicUsize::new(0));
        let end = patiently(&bench.desk.client, || {
            let at = tries.fetch_add(1, Ordering::SeqCst);
            async move {
                match at {
                    0..=2_000 => Err(Failure::here("no way there")),
                    2_001 => Err(Failure::of(Code::Off, "off")),
                    2_002 => Err(Failure::of(Code::StoreFault, "S3")),
                    _ => Ok(at),
                }
            }
        })
        .await;
        assert_eq!((end.unwrap(), start.elapsed()), (2_003, 2_003 * PAUSE));
        for code in [Code::TokenReplaced, Code::TokenEnded, Code::NoSuchMessage] {
            let end = patiently(&bench.desk.client, || async { Err::<(), _>(Failure::of(code, "no")) }).await;
            assert_eq!(end.unwrap_err().code, Some(code));
        }
    }

    #[tokio::test]
    async fn nothing_waits_for_a_token_that_is_not_there() {
        let bench = bench(How::Asked, BTreeMap::new(), |_, _| answer(200, &json!({"state": "confirmed"}))).await;
        struct Nothing;
        impl super::super::client::TokenSource for Nothing {
            fn token(&self) -> std::result::Result<crate::wire::redact::Secret<String>, Failure> {
                Err(Failure::here("there is none: ai-env messenger tokens makes it"))
            }
        }
        let client = bench.desk.client.holder(Arc::new(Nothing));
        let end = timeout(Duration::from_secs(5), report_ends(&client, &[17], &[])).await.expect("at once");
        assert!(end.unwrap_err().text.contains("ai-env messenger tokens"));
        assert!(bench.relay.asked().is_empty());
        report_ends(&bench.desk.client, &[17], &[18]).await.unwrap();
        assert_eq!(bench.relay.lines(), ["POST /v1/messages/17/state", "POST /v1/messages/18/state"]);
    }

    #[test]
    fn a_time_limit_ends_what_has_no_end_and_no_limit_never_does() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
        runtime.block_on(async {
            let start = Instant::now();
            assert_eq!(within(Some(start + Duration::from_secs(9)), std::future::pending::<()>()).await, None);
            assert_eq!(start.elapsed(), Duration::from_secs(9));
            assert_eq!(within(None, async { sleep(Duration::from_secs(90 * 86_400)).await; 1 }).await, Some(1));
            // Nothing is done after the end either.
            assert_eq!(within(Some(start), std::future::pending::<()>()).await, None);
        });
        assert!(Instant::now().checked_add(Duration::from_secs(u64::MAX)).is_none(), "which is taken as no limit");
    }

    #[test]
    fn a_text_on_standard_input_stays_as_it_is_and_is_never_read_without_end() {
        assert_eq!(read_text(&b"a\r\n b\n\n"[..]).unwrap(), "a\r\n b\n\n");
        assert!(read_text(&b"a\xffb"[..]).unwrap_err().to_string().contains("not UTF-8"));
        assert_eq!(read_text(std::io::repeat(b'x')).unwrap().len(), TEXT_MAX + 1);
        let cut = "\u{430}".repeat(TEXT_MAX);
        assert!(read_text(cut.as_bytes()).unwrap().len() > TEXT_MAX);
    }

    #[tokio::test]
    async fn a_refused_send_is_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, bench) = agent(bench(How::Asked, BTreeMap::new(), |_, _| refusal(Code::InboxFull, "full")).await, dir.path());
        assert_eq!(code(agent.send(json!({"to": ["vm-1"], "text": "x"})).await), 1);
        assert!(bench.sent().len() == 1 && !agent.unsent.exists());
    }
}
