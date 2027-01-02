//! The agent tokens of a chat: the `AI_ENV_JWT_NAME=TOKEN` lines of the `.env` at its project's root, which the owner
//! puts there. The MCP server ([`crate::mcp`]) runs as the agent and reads them here at every tool call, so a line set a
//! moment ago counts and none is kept. It picks the token to send; the relay and the worker verify it.
//!
//! The texts here go to the model. They name lines, sources and times, never a token, and say what the user has to do:
//! the model can neither mint a token nor find one elsewhere.
use crate::local::AgentToken;
use ai_env_worker::agent_env::{pick, read, unreadable, valid_name, AgentLine, Pick, FILE_MAX, PREFIX};
use ai_env_worker::globs::valid_id;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

/// The file at the project's root.
pub const ENV_FILE: &str = ".env";
/// The most line names a text lists.
const NAMES_SHOWN: usize = 8;
/// What the user does for a new token: the end of every text that asks for one.
const HOW: &str = "The user mints it on their Mac (`ai-env relay token mint SCOPE --agent NAME --ttl 1h|8h|24h|7d`) and puts its AI_ENV_JWT_ line into that file, or pastes the line into this chat.";

/// The top of the checkout that holds `start`: the nearest directory with a `.git`, which for the shim's spawn directory
/// is the root the Mac seeded, a chat of a subdirectory included. In a linked worktree it is the main checkout, where
/// the owner's `.env` lies: git copies no ignored file into a worktree. Outside a checkout, `start`.
#[must_use]
pub fn project_root(start: &Path) -> PathBuf {
    let Some(top) = start.ancestors().find(|d| std::fs::symlink_metadata(d.join(".git")).is_ok()) else {
        return start.to_path_buf();
    };
    main_checkout(top).unwrap_or_else(|| top.to_path_buf())
}

/// The main checkout of the linked worktree `top`: its `.git` is a file that names a git directory with a `commondir`.
/// `None` for a checkout of its own, a submodule and a bare repository's worktree.
fn main_checkout(top: &Path) -> Option<PathBuf> {
    let link = top.join(".git");
    if !std::fs::symlink_metadata(&link).ok()?.is_file() {
        return None;
    }
    let git_dir = top.join(std::fs::read_to_string(&link).ok()?.strip_prefix("gitdir:")?.trim());
    let common = git_dir.join(std::fs::read_to_string(git_dir.join("commondir")).ok()?.trim());
    let common = std::fs::canonicalize(common).ok()?;
    if common.file_name()? != ".git" {
        return None;
    }
    common.parent().map(Path::to_path_buf)
}

/// The project whose `.env` is read, fixed when the server starts: claude starts its servers in the directory the shim
/// started it in, and a directory it enters later, or a repository made below, changes nothing.
#[derive(Debug, Clone)]
pub struct Project {
    root: PathBuf,
}

/// The token of a call, and what a text about it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// Its line's name, without the prefix.
    pub name: String,
    pub token: AgentToken,
    /// Other unexpired lines whose token names the source and op too.
    pub others: Vec<String>,
}

/// The tokens for a catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The unexpired ones, the one that ends last first.
    pub tokens: Vec<AgentToken>,
    /// Their lines' names, in the same order.
    pub names: Vec<String>,
    /// What to say of the other lines: ended or damaged ones.
    pub note: Option<String>,
}

impl Project {
    /// The project around `start` ([`project_root`]).
    #[must_use]
    pub fn around(start: &Path) -> Project {
        let root = project_root(start);
        Project { root: std::fs::canonicalize(&root).unwrap_or(root) }
    }

    /// The project around this process's working directory.
    #[must_use]
    pub fn here() -> Project {
        Project::around(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
    }

    /// The project's directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The path the texts name.
    pub(crate) fn file(&self) -> PathBuf {
        self.root.join(ENV_FILE)
    }

    /// The `.env`'s text; a missing file is an empty one. A regular file inside the project, a symlink to one included,
    /// of at most [`FILE_MAX`] bytes; else what is wrong with it.
    pub(crate) fn text(&self) -> Result<String, String> {
        let wrong = |what: &str| format!("{} cannot be read: {what}. The agent tokens are in that file, so ask the user to put it right.", self.file().display());
        let io = |e: &std::io::Error| wrong(&e.kind().to_string());
        let real = match std::fs::canonicalize(self.file()) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(io(&e)),
        };
        if !real.starts_with(&self.root) {
            return Err(wrong("it is a symlink out of the project"));
        }
        // Never a wait for a FIFO's writer.
        let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&real).map_err(|e| io(&e))?;
        if !file.metadata().map_err(|e| io(&e))?.is_file() {
            return Err(wrong("it is not a regular file"));
        }
        let mut bytes = Vec::new();
        file.take(FILE_MAX as u64 + 1).read_to_end(&mut bytes).map_err(|e| io(&e))?;
        if bytes.len() > FILE_MAX {
            return Err(wrong(&format!("it is over {FILE_MAX} bytes")));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The token to send for `source` and `op` at `now` (unix seconds): the line `named`, or the unexpired one that names
    /// them and ends last. `Err` is the text for the model.
    pub fn for_call(&self, source: &str, op: &str, named: Option<&str>, now: u64) -> Result<Chosen, String> {
        let text = self.text()?;
        let (lines, damaged) = (read(&text), unreadable(&text));
        let what = target(source, op);
        let names = |l: &&AgentLine| l.claims.scope.names(source, op);
        let line = match named {
            Some(name) => {
                let Some(line) = lines.iter().find(|l| l.name == name) else {
                    if damaged.iter().any(|d| d == name) {
                        return Err(self.damaged(&[name.to_string()]));
                    }
                    return Err(format!("{} has no line {PREFIX}{name}{}. Leave token out, and the tool takes the token that names {what}.", self.file().display(), holds(&lines)));
                };
                if !names(&line) {
                    return Err(format!("The agent token {PREFIX}{name} does not name {what}. Leave token out, and the tool takes one that does."));
                }
                if line.claims.exp <= now {
                    return Err(self.ended(line, &what, now));
                }
                line
            }
            None => match pick(&lines, source, op, now) {
                Pick::Token(line) => line,
                Pick::Expired(line) => return Err(with(self.ended(line, &what, now), &self.also_damaged(&damaged))),
                Pick::None if lines.is_empty() && damaged.is_empty() => return Err(self.none(&what)),
                Pick::None if lines.is_empty() => return Err(self.damaged(&damaged)),
                Pick::None => {
                    let text = format!("No agent token in {} names {what}{}, and a call without one fails. Ask the user for a token whose scope names {what}. {HOW}", self.file().display(), holds(&lines));
                    return Err(with(text, &self.also_damaged(&damaged)));
                }
            },
        };
        let others = lines.iter().filter(names).filter(|l| l.claims.exp > now && l.name != line.name).map(|l| l.name.clone()).collect();
        Ok(Chosen { name: line.name.clone(), token: AgentToken(line.token.clone()), others })
    }

    /// Every unexpired token at `now`. `Err` is the text for the model when there is none.
    pub fn for_catalog(&self, now: u64) -> Result<Held, String> {
        let text = self.text()?;
        let (lines, damaged) = (read(&text), unreadable(&text));
        let (mut good, ended): (Vec<AgentLine>, Vec<AgentLine>) = lines.into_iter().partition(|l| l.claims.exp > now);
        good.sort_by_key(|l| std::cmp::Reverse(l.claims.exp));
        let gone = if ended.is_empty() { String::new() } else { format!("Ended agent tokens: {}.", list(ended.iter().map(|l| format!("{PREFIX}{} ({})", l.name, since(l.claims.exp, now))))) };
        if good.is_empty() {
            return Err(match (ended.is_empty(), damaged.is_empty()) {
                (true, true) => self.none("the source you need"),
                (true, false) => self.damaged(&damaged),
                (false, _) => with(format!("Every agent token in {} has ended, and no source answers without one. {gone} Ask the user for a new one. {HOW}", self.file().display()), &self.also_damaged(&damaged)),
            });
        }
        let note = with(gone, &self.also_damaged(&damaged));
        Ok(Held { names: good.iter().map(|l| l.name.clone()).collect(), tokens: good.into_iter().map(|l| AgentToken(l.token)).collect(), note: Some(note).filter(|n| !n.is_empty()) })
    }

    /// The text for a call whose token the relay or the worker refused: every reason there may be, since neither says which.
    #[must_use]
    pub fn refused(&self, chosen: &Chosen, source: &str, op: &str) -> String {
        format!(
            "The relay refused the agent token {PREFIX}{} although its time is not over: the user took it back, or signed it with a key that is no longer in use, or made it for 7 days, which an older relay or worker does not take.{} Ask the user for a new one that names {} (now in {}). {HOW}",
            chosen.name,
            others(chosen),
            target(source, op),
            self.file().display()
        )
    }

    /// The text for a catalog whose tokens, all unexpired, the relay refused.
    #[must_use]
    pub fn all_refused(&self, held: &Held) -> String {
        let text = format!(
            "The relay refused every unexpired agent token of this project ({}): the user took them back, or they were made for another relay, or signed with a key that is no longer in use, or made for 7 days, which an older relay does not take. No source answers without one. Ask the user for a new one (now in {}). {HOW}",
            lines_of(&held.names),
            self.file().display()
        );
        with(text, held.note.as_deref().unwrap_or_default())
    }

    fn none(&self, what: &str) -> String {
        format!("This project has no agent token: {} holds no {PREFIX} line, and no source answers without one. Ask the user for a token whose scope names {what}. {HOW}", self.file().display())
    }

    fn ended(&self, line: &AgentLine, what: &str, now: u64) -> String {
        format!("The agent token {PREFIX}{}, which names {what}, {} (in {}). Ask the user for a new one. {HOW}", line.name, since(line.claims.exp, now), self.file().display())
    }

    fn damaged(&self, names: &[String]) -> String {
        format!("{} Ask the user to put the whole line in again, or a new token. {HOW}", self.also_damaged(names))
    }

    /// One sentence on damaged lines; empty without one.
    fn also_damaged(&self, names: &[String]) -> String {
        if names.is_empty() {
            return String::new();
        }
        format!("Damaged in {}, because the value is not one whole token: {}.", self.file().display(), list(names.iter().map(|n| format!("{PREFIX}{n}"))))
    }
}

/// The text for a call whose token names the source and op and that was still `not granted`.
#[must_use]
pub fn not_granted(chosen: &Chosen, source: &str, op: &str) -> String {
    format!(
        "not granted: {PREFIX}{} names {}, but there is no such source or op, or the token's limits (tables, log units, paths) leave this call out, or the source also needs the user's approval of this chat.{}",
        chosen.name,
        target(source, op),
        others(chosen)
    )
}

/// The text for a catalog that is empty although the project holds unexpired tokens.
#[must_use]
pub fn nothing_listed(held: &Held, source: Option<&str>) -> String {
    let names = lines_of(&held.names);
    let text = match source {
        Some(s) => format!("The relay lists no source {} for this project's unexpired agent tokens ({names}): none of them names it, or the relay has no such source. Without the source argument the tool lists what they open.", shown(s)),
        None => format!("The relay lists no source for this project's unexpired agent tokens ({names}): it has none now that those it accepts name. Tell the user, who can check the tokens' scopes and the workers on their Mac."),
    };
    with(text, held.note.as_deref().unwrap_or_default())
}

/// What a catalog's note says of the lines `names`, whose tokens the relay refused while it took others.
#[must_use]
pub fn some_refused(names: &[String]) -> String {
    format!("The relay refused {}, although their time is not over: the user took them back, or they were made for another relay or with a key no longer in use, or for 7 days, which an older relay does not take.", lines_of(names))
}

fn lines_of(names: &[String]) -> String {
    list(names.iter().map(|n| format!("{PREFIX}{n}")))
}

/// The `token` argument as a line's name, with or without the prefix. Whatever is no name may be a token: the refusal
/// never repeats it.
pub fn line_name(arg: &str) -> Result<&str, &'static str> {
    let name = arg.strip_prefix(PREFIX).unwrap_or(arg);
    if valid_name(name) {
        Ok(name)
    } else {
        Err("token takes the name of an AI_ENV_JWT_NAME line in the project's .env (A-Z, 0-9 and _), never a token itself: leave it out, and the tool takes the token that names the source and op")
    }
}

/// `a` and then `b`, a space between two that hold something.
fn with(a: String, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (_, true) => a,
        (true, false) => b.to_string(),
        (false, false) => format!("{a} {b}"),
    }
}

/// `source/op`, when both are names: a text repeats nothing else that the model wrote.
fn target(source: &str, op: &str) -> String {
    if valid_id(source) && valid_id(op) {
        format!("{source}/{op}")
    } else {
        "that source and op".to_string()
    }
}

/// A source's name as a text writes it, under [`target`]'s rule.
fn shown(source: &str) -> &str {
    if valid_id(source) {
        source
    } else {
        "of that name"
    }
}

/// Up to [`NAMES_SHOWN`] items, with commas, and how many more there are.
fn list(items: impl ExactSizeIterator<Item = String>) -> String {
    let more = items.len().saturating_sub(NAMES_SHOWN);
    let mut text = items.take(NAMES_SHOWN).collect::<Vec<_>>().join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

/// ` (it holds AI_ENV_JWT_A, …)`; empty without a line.
fn holds(lines: &[AgentLine]) -> String {
    if lines.is_empty() {
        return String::new();
    }
    format!(" (it holds {})", list(lines.iter().map(|l| format!("{PREFIX}{}", l.name))))
}

/// A sentence on the other tokens for the same call; empty without one.
fn others(chosen: &Chosen) -> String {
    if chosen.others.is_empty() {
        return String::new();
    }
    format!(" This project also holds {} for it: name one in the token argument to try it.", list(chosen.others.iter().map(|n| format!("{PREFIX}{n}"))))
}

/// `ended 2 h 5 min ago, at 2027-01-15 08:00 UTC`: how long ago first, because the model may not know the time.
fn since(exp: u64, now: u64) -> String {
    let minutes = now.saturating_sub(exp) / 60;
    let ago = match (minutes / 1_440, minutes / 60 % 24, minutes % 60) {
        (0, 0, 0) => "less than a minute".to_string(),
        (0, 0, m) => format!("{m} min"),
        (0, h, m) => format!("{h} h {m} min"),
        (d, h, _) => format!("{d} d {h} h"),
    };
    format!("ended {ago} ago, at {}", utc(exp))
}

/// `unix` as `YYYY-MM-DD HH:MM UTC` (days to a civil date, H. Hinnant's algorithm).
fn utc(unix: u64) -> String {
    let (days, minutes) = (unix / 86_400, unix % 86_400 / 60);
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = era * 400 + yoe + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", minutes / 60, minutes % 60)
}

/// Unix seconds now.
#[must_use]
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Tokens and projects for the unit tests, made when they run.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use ai_env_worker::agent_env::line;
    use ai_env_worker::agent_jwt::{assemble, signing_input, AgentClaims};
    use ai_env_worker::ai_env_source::scope::{Scope, UrlEntry};

    /// A token's shape for `source/op` that ends at `exp`, one hour after its start; its signature is `fill` over and
    /// over, since nothing in the VM checks one.
    pub(crate) fn token(source: &str, op: &str, exp: u64, fill: u8) -> String {
        let claims = AgentClaims {
            iss: "mac".into(),
            sub: "research".into(),
            aud: "relay-test".into(),
            iat: exp - 3_600,
            exp,
            ttl: 3_600,
            jti: format!("0199a1b2-0000-7000-8000-0000000000{fill:02x}"),
            scope: Scope { url: vec![UrlEntry { source: source.into(), ops: vec![op.into()], paths: None }], ..Scope::default() },
        };
        assemble(&signing_input(&"k".repeat(43), &claims).expect("an input"), &[fill; 3_309])
    }

    /// A project in a directory of its own whose `.env` holds `lines` (names and tokens).
    pub(crate) fn project(lines: &[(&str, &str)]) -> (tempfile::TempDir, Project) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join(ENV_FILE), lines.iter().map(|(n, t)| line(n, t) + "\n").collect::<String>()).unwrap();
        let project = Project::around(dir.path());
        (dir, project)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{project, token};
    use super::*;
    use ai_env_worker::agent_env::line;

    /// 2027-01-15 08:00:00 UTC.
    const NOW: u64 = 1_800_000_000;

    /// No text may hold a run of a token: every segment's start and the filler of its signature.
    fn holds_no_token(text: &str, tokens: &[&str]) {
        for t in tokens {
            for part in t.split('.') {
                assert!(!text.contains(&part[..24]), "{text}");
            }
        }
    }

    /// The root is the checkout's top from the top and from below it, the main checkout from a linked worktree (its own
    /// `.env` is not read), a submodule itself, and the start itself outside a checkout.
    #[test]
    fn the_project_is_the_checkouts_top_and_a_worktrees_main_checkout() {
        let t = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(t.path()).unwrap().join("repo");
        let deep = top.join("a/b");
        std::fs::create_dir_all(&deep).unwrap();
        assert_eq!(project_root(&deep), deep, "no checkout");
        std::fs::create_dir_all(top.join(".git/worktrees/w")).unwrap();
        std::fs::write(top.join(".git/worktrees/w/commondir"), "../..\n").unwrap();
        assert_eq!((project_root(&top), project_root(&deep)), (top.clone(), top.clone()));
        let linked = top.join(".claude/worktrees/w");
        std::fs::create_dir_all(linked.join("src")).unwrap();
        std::fs::write(linked.join(".git"), format!("gitdir: {}\n", top.join(".git/worktrees/w").display())).unwrap();
        assert_eq!((project_root(&linked), project_root(&linked.join("src"))), (top.clone(), top.clone()), "a linked worktree");
        std::fs::write(linked.join(".git"), "gitdir: ../../../.git/worktrees/w\n").unwrap();
        assert_eq!(project_root(&linked), top, "a relative link");
        let module = top.join("module");
        std::fs::create_dir_all(top.join(".git/modules/module")).unwrap();
        std::fs::create_dir(&module).unwrap();
        std::fs::write(module.join(".git"), "gitdir: ../.git/modules/module\n").unwrap();
        assert_eq!(project_root(&module), module, "a submodule");
    }

    /// The same with git's own files: a worktree of a real repository. The spawn directory's root is what git calls the
    /// top level.
    #[test]
    fn a_worktree_git_made_leads_to_its_main_checkout() {
        let t = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(t.path()).unwrap().join("repo");
        let git = |args: &[&str]| {
            let mut cmd = std::process::Command::new("git");
            cmd.args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]).args(args).current_dir(&top);
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_SYSTEM", "/dev/null");
            let out = cmd.output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        std::fs::create_dir_all(top.join("sub")).unwrap();
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "one"]);
        git(&["worktree", "add", "-q", "--detach", "linked"]);
        assert_eq!(project_root(&top.join("sub")), PathBuf::from(git(&["rev-parse", "--show-toplevel"])));
        assert_eq!(project_root(&top.join("linked")), top);
    }

    /// A missing file is an empty one; a line written later counts at the next call; a symlink inside the project is
    /// followed, one out of it refused, and so are a directory, a FIFO (without a wait) and a file over the cap.
    #[test]
    fn the_env_file_is_read_at_each_call_and_only_inside_the_project() {
        let one = token("app-logs", "read", NOW + 60, 1);
        let (dir, p) = project(&[]);
        let file = dir.path().join(ENV_FILE);
        let ask = || p.for_call("app-logs", "read", None, NOW).map(|c| c.name);
        std::fs::remove_file(&file).unwrap();
        assert!(ask().unwrap_err().starts_with("This project has no agent token: "));
        std::fs::write(&file, line("ONE", &one)).unwrap();
        assert_eq!(ask().as_deref(), Ok("ONE"), "read anew");
        std::fs::rename(&file, dir.path().join("env.local")).unwrap();
        std::os::unix::fs::symlink("env.local", &file).unwrap();
        assert_eq!(ask().as_deref(), Ok("ONE"), "a symlink inside the project");
        std::fs::remove_file(&file).unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("env"), line("ONE", &one)).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join("env"), &file).unwrap();
        assert!(ask().unwrap_err().contains("cannot be read: it is a symlink out of the project."));
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(ask().unwrap_err().contains("cannot be read: it is not a regular file."));
        std::fs::remove_dir(&file).unwrap();
        let path = std::ffi::CString::new(file.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a FIFO made at a path of this test's own directory.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert!(ask().unwrap_err().contains("cannot be read: it is not a regular file."));
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, format!("{}\n{}", line("ONE", &one), "#".repeat(FILE_MAX))).unwrap();
        assert!(ask().unwrap_err().contains("cannot be read: it is over 1048576 bytes."));
    }

    /// Each reason a call goes without a token has a text of its own: what it says, whom to ask, no token in it.
    #[test]
    fn each_missing_token_has_its_text() {
        let (long, short) = (token("app-logs", "read", NOW + 600, 1), token("app-logs", "read", NOW + 60, 2));
        let (gone, other) = (token("orders-db", "query", NOW - 7_500, 3), token("shop-api", "get", NOW + 60, 4));
        let all = [long.as_str(), &short, &gone, &other];
        let (dir, p) = project(&[("LONG", &long), ("SHORT", &short), ("GONE", &gone), ("OTHER", &other)]);
        let file = std::fs::canonicalize(dir.path()).unwrap().join(ENV_FILE).display().to_string();
        let say = |p: &Project, source: &str, op: &str, named: Option<&str>| {
            let text = p.for_call(source, op, named, NOW).unwrap_err();
            holds_no_token(&text, &all);
            text
        };

        let c = p.for_call("app-logs", "read", None, NOW).unwrap();
        assert_eq!((c.name.as_str(), &c.token.0, c.others.as_slice()), ("LONG", &long, ["SHORT".to_string()].as_slice()));
        let c = p.for_call("app-logs", "read", Some("SHORT"), NOW).unwrap();
        assert_eq!((c.name.as_str(), &c.token.0), ("SHORT", &short));

        let ended = say(&p, "orders-db", "query", None);
        assert_eq!(ended, format!("The agent token AI_ENV_JWT_GONE, which names orders-db/query, ended 2 h 5 min ago, at 2027-01-15 05:55 UTC (in {file}). Ask the user for a new one. {HOW}"));
        assert_eq!(say(&p, "orders-db", "query", Some("GONE")), ended);
        let none = say(&p, "host-stats", "read", None);
        assert_eq!(none, format!("No agent token in {file} names host-stats/read (it holds AI_ENV_JWT_LONG, AI_ENV_JWT_SHORT, AI_ENV_JWT_GONE, AI_ENV_JWT_OTHER), and a call without one fails. Ask the user for a token whose scope names host-stats/read. {HOW}"));
        assert!(say(&p, "app-logs", "read", Some("OTHER")).starts_with("The agent token AI_ENV_JWT_OTHER does not name app-logs/read. "));
        assert!(say(&p, "app-logs", "read", Some("NEW")).starts_with(&format!("{file} has no line AI_ENV_JWT_NEW (it holds AI_ENV_JWT_LONG, ")));
        // What the model wrote comes back only when it is a name.
        assert!(say(&p, &long, "read", None).contains(" names that source and op "));

        let (_dir, p) = project(&[]);
        assert!(say(&p, "app-logs", "read", None).ends_with(&format!(" holds no AI_ENV_JWT_ line, and no source answers without one. Ask the user for a token whose scope names app-logs/read. {HOW}")));
        let (_dir, p) = project(&[("CUT", &long[..4_000])]);
        let damaged = say(&p, "app-logs", "read", None);
        assert!(damaged.starts_with("Damaged in ") && damaged.contains("because the value is not one whole token: AI_ENV_JWT_CUT. Ask the user to put the whole line in again"), "{damaged}");
        assert_eq!(say(&p, "app-logs", "read", Some("CUT")), damaged);
        // Beside an ended one, the damaged line is named too: it may be the new token.
        let (_dir, p) = project(&[("GONE", &gone), ("CUT", &long[..4_000])]);
        let both = say(&p, "orders-db", "query", None);
        assert!(both.contains("AI_ENV_JWT_GONE, which names orders-db/query, ended") && both.contains("not one whole token: AI_ENV_JWT_CUT."), "{both}");
    }

    /// The end is a token's last second no more: at `exp` it has ended, a second before it has not.
    #[test]
    fn a_token_ends_at_its_exp() {
        let one = token("app-logs", "read", NOW, 1);
        let (_dir, p) = project(&[("ONE", &one)]);
        assert!(p.for_call("app-logs", "read", None, NOW - 1).is_ok() && p.for_catalog(NOW - 1).is_ok());
        assert!(p.for_call("app-logs", "read", None, NOW).unwrap_err().contains("ended less than a minute ago, at 2027-01-15 08:00 UTC"));
        assert!(p.for_call("app-logs", "read", Some("ONE"), NOW).unwrap_err().contains("ended less than a minute ago"));
        assert!(p.for_catalog(NOW).unwrap_err().contains("AI_ENV_JWT_ONE (ended less than a minute ago"));
    }

    /// A catalog takes every unexpired token, the one that ends last first, and notes the rest; without one, a text that
    /// says why.
    #[test]
    fn a_catalog_takes_every_unexpired_token() {
        let tokens: Vec<String> = (1..=12).map(|i| token("app-logs", "read", NOW + u64::from(i), i)).collect();
        let names: Vec<String> = (1..=12).map(|i| format!("N{i}")).collect();
        let (gone, cut) = (token("orders-db", "query", NOW - 90_000, 99), tokens[0][..4_000].to_string());
        let mut lines: Vec<(&str, &str)> = names.iter().map(String::as_str).zip(tokens.iter().map(String::as_str)).collect();
        lines.extend([("GONE", gone.as_str()), ("CUT", cut.as_str())]);
        let (_dir, p) = project(&lines);
        let held = p.for_catalog(NOW).unwrap();
        assert_eq!(held.names, names.iter().rev().cloned().collect::<Vec<_>>());
        assert_eq!(held.tokens.iter().map(|t| &t.0).collect::<Vec<_>>(), tokens.iter().rev().collect::<Vec<_>>());
        let note = held.note.clone().unwrap();
        assert!(note.contains("AI_ENV_JWT_GONE (ended 1 d 1 h ago, at 2027-01-14 07:00 UTC)") && note.contains("not one whole token: AI_ENV_JWT_CUT."), "{note}");
        let nothing = nothing_listed(&held, None);
        assert!(nothing.starts_with("The relay lists no source for this project's unexpired agent tokens (AI_ENV_JWT_N12, AI_ENV_JWT_N11, ") && nothing.contains(" and 4 more)") && nothing.ends_with(&note), "{nothing}");
        assert!(nothing_listed(&held, Some("shop-api")).starts_with("The relay lists no source shop-api for "));
        holds_no_token(&nothing, &tokens.iter().map(String::as_str).collect::<Vec<_>>());

        assert_eq!(project(&[("ONE", &tokens[0])]).1.for_catalog(NOW).unwrap().note, None);
        assert!(project(&[]).1.for_catalog(NOW).unwrap_err().starts_with("This project has no agent token: "));
        assert!(project(&[("GONE", &gone)]).1.for_catalog(NOW).unwrap_err().contains("has ended, and no source answers without one. Ended agent tokens: AI_ENV_JWT_GONE (ended 1 d 1 h ago"));
        assert!(project(&[("CUT", &cut)]).1.for_catalog(NOW).unwrap_err().starts_with("Damaged in "));
    }

    /// `token` is a line's name with or without the prefix; anything else, a whole token first of all, is refused by one
    /// fixed text.
    #[test]
    fn the_token_argument_is_a_lines_name() {
        assert_eq!((line_name("APP_LOGS"), line_name("AI_ENV_JWT_APP_LOGS")), (Ok("APP_LOGS"), Ok("APP_LOGS")));
        let whole = token("app-logs", "read", NOW, 1);
        for bad in [whole.as_str(), &format!("AI_ENV_JWT_ONE={whole}"), "", "app_logs", "AI_ENV_JWT_", "A B"] {
            assert!(line_name(bad).unwrap_err().starts_with("token takes the name of an AI_ENV_JWT_NAME line"));
        }
    }

    /// The date arithmetic at a leap day, a century's end and the epoch.
    #[test]
    fn a_time_is_shown_in_utc() {
        for (unix, want) in [(0, "1970-01-01 00:00 UTC"), (951_782_400, "2000-02-29 00:00 UTC"), (1_835_438_399, "2028-02-29 11:59 UTC"), (4_102_444_800, "2100-01-01 00:00 UTC"), (NOW, "2027-01-15 08:00 UTC")] {
            assert_eq!(utc(unix), want);
        }
    }
}
