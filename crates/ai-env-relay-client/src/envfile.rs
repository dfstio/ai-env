//! The project's `.env` as the Mac reaches it: `ai-env-relay-mcp --env-file read|set`, a short command the Mac runs in the
//! chat's directory as the agent (`bridge::relay::vm_env`). `read` answers the token lines and the credential lines
//! ([`crate::credentials`]) and no other line of the file; `set` puts lines there: a token or a credential the owner pasted
//! into the chat or gave it from a terminal, and the ones a chat brings to its next VM. The project is the one the MCP
//! server reads ([`Project`]): both start in the same directory.
//!
//! A request comes on stdin and an answer goes to stdout, one JSON object each, since an argument list is world readable
//! in the VM. A refusal names what is wrong with the file and never what it holds.
use crate::credentials::{self, valid_value, valid_variable, CREDENTIALS_MAX, VALUE_MAX};
use crate::tokens::{Project, ENV_FILE};
use ai_env_worker::agent_env::{read, unreadable, upsert, valid_name, without_ended, AgentLine, FILE_MAX, NAME_MAX, TOKENS_MAX};
use ai_env_worker::agent_jwt::{peek, TOKEN_MAX};
use serde::{Deserialize, Serialize};
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

/// The most bytes of a request: every token and every credential a file may hold, with their names. JSON writes a quote and
/// a backslash of a credential as two characters.
pub const REQUEST_MAX: usize = TOKENS_MAX * (TOKEN_MAX + NAME_MAX + 64) + CREDENTIALS_MAX * (2 * VALUE_MAX + NAME_MAX + 96);
/// How long a `set` waits for another one on the same file.
const LOCK_WAIT: Duration = Duration::from_secs(3);
/// The lock and the new file on its way, in the git directory: git never adds what lies there, whatever `.gitignore` says.
const LOCK_FILE: &str = "ai-env-env.lock";
const NEW_FILE: &str = "ai-env-env.new";
/// The repository's own list of what git ignores there, on every branch, and this file's line in it.
const EXCLUDE_FILE: &str = "info/exclude";
const EXCLUDE_LINE: &str = "/.env";

/// What to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Op {
    /// Answer the token and credential lines
    Read,
    /// Set the lines of the request on stdin
    Set,
}

/// Which line a token goes to. A credential goes to the line of its name, whose variable is what the agent knows it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// The line of that name, whatever it holds.
    Named,
    /// The line that holds this token already; else the name, or the name with a number after it when its line holds an
    /// unexpired token. A token without a name of its own, or one a chat brings from another VM. Of a credential, which a
    /// chat brings too: a line of its name that is there already stays as it is.
    Free,
}

/// One token of a request.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Put {
    pub name: String,
    pub token: String,
    pub place: Place,
}

/// Without the token.
impl std::fmt::Debug for Put {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Put({} {:?}, {} bytes)", self.name, self.place, self.token.len())
    }
}

/// One credential of a request.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutCredential {
    /// Its whole variable.
    pub name: String,
    pub value: String,
    pub place: Place,
}

/// Without the value.
impl std::fmt::Debug for PutCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PutCredential({} {:?}, {} bytes)", self.name, self.place, self.value.len())
    }
}

/// A `set`'s request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRequest {
    pub tokens: Vec<Put>,
    /// Lines a later request is to set: whether the file has room for them too.
    #[serde(default)]
    pub names: Vec<String>,
    /// An image from before them refuses a request that has this field (`bad_request`).
    #[serde(default)]
    pub credentials: Vec<PutCredential>,
}

/// One token line of the file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub name: String,
    pub token: String,
}

/// Without the token.
impl std::fmt::Debug for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Line({}, {} bytes)", self.name, self.token.len())
    }
}

/// One credential line of the file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    /// Its whole variable.
    pub name: String,
    pub value: String,
}

/// Without the value.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Credential({}, {} bytes)", self.name, self.value.len())
    }
}

/// What a run answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// `read`: the token lines, the names of those whose value is not one whole token, and the credential lines (none: the
    /// field is left out).
    Held {
        lines: Vec<Line>,
        damaged: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        credentials: Vec<Credential>,
    },
    /// `set`: the line each token of the request is on, in its order, then each credential's.
    Set { names: Vec<String> },
    /// Nothing was read or changed.
    Refused { code: String, message: String },
}

fn refused(code: &str, message: impl Into<String>) -> Reply {
    Reply::Refused { code: code.into(), message: message.into() }
}

fn failed(step: &str, e: &std::io::Error) -> Reply {
    refused("io", format!("{step}: {}", e.kind()))
}

/// Run `op` on `project`, a `set`'s request from `input`.
#[must_use]
pub fn answer(op: Op, project: &Project, input: &mut dyn std::io::Read, now: u64) -> Reply {
    match op {
        Op::Read => match project.text() {
            Ok(text) => Reply::Held {
                damaged: unreadable(&text),
                lines: read(&text).into_iter().map(|l| Line { name: l.name, token: l.token }).collect(),
                credentials: credentials::read(&text).into_iter().map(|(name, value)| Credential { name, value }).collect(),
            },
            Err(message) => refused("unreadable", message),
        },
        Op::Set => {
            let mut bytes = Vec::new();
            match input.take(REQUEST_MAX as u64 + 1).read_to_end(&mut bytes) {
                Err(e) => failed("the request", &e),
                Ok(_) if bytes.len() > REQUEST_MAX => refused("bad_request", "the request is too long"),
                // serde's own text could quote a part of the request.
                Ok(_) => match serde_json::from_slice::<SetRequest>(&bytes) {
                    Err(_) => refused("bad_request", "the request is not the JSON this command takes"),
                    Ok(req) => set(project, &req, now).map_or_else(|r| r, |names| Reply::Set { names }),
                },
            }
        }
    }
}

/// Set what `req` holds in the project's `.env`, all of it or nothing, and answer the lines' names. The file is replaced in
/// one step, mode 0600; it is refused when it is a symlink or no regular file, and when git tracks it: a token must not reach
/// a commit. The repository's own exclude list names it from then on, so that no branch's `.gitignore` decides that. A file
/// with no room for the tokens and the lines `req.names` asks about loses its ended tokens first. A request with nothing to
/// set leaves the file as it is and answers whether those lines would be taken.
pub fn set(project: &Project, req: &SetRequest, now: u64) -> Result<Vec<String>, Reply> {
    let (puts, later) = (&req.tokens[..], &req.names[..]);
    if puts.len() > TOKENS_MAX || later.len() > TOKENS_MAX {
        return Err(refused("bad_request", format!("a request sets at most {TOKENS_MAX} tokens")));
    }
    if !puts.iter().map(|p| &p.name).chain(later).all(|name| valid_name(name)) {
        return Err(refused("bad_request", "a line's name is 1 to 64 of A-Z, 0-9 and _"));
    }
    for p in puts {
        if p.token.len() > TOKEN_MAX || peek(&p.token).is_err() {
            return Err(refused("bad_token", format!("the value for {} is not one whole agent token", p.name)));
        }
    }
    // Another code than `bad_request`, by which the Mac knows an image from before credentials.
    if !req.credentials.iter().all(|c| valid_variable(&c.name)) {
        return Err(refused("bad_credential", "a credential's variable is none of ai-docker's"));
    }
    if let Some(c) = req.credentials.iter().find(|c| !valid_value(&c.value)) {
        return Err(refused("bad_credential", format!("the value for {} is not one line of at most {VALUE_MAX} bytes without control characters", c.name)));
    }
    let git_dir = project.root().join(".git");
    if !std::fs::symlink_metadata(&git_dir).is_ok_and(|m| m.is_dir()) {
        return Err(refused("no_checkout", format!("{} is not the top of a git checkout", project.root().display())));
    }
    let _lock = lock(&git_dir.join(LOCK_FILE))?;
    ignored(project.root(), &git_dir)?;
    let old = own_text(project)?;
    let placed = placed(&old, puts, later, now).or_else(|| placed(&without_ended(&old, now), puts, later, now));
    let Some((text, names)) = placed else {
        return Err(refused("full", format!("{ENV_FILE} has no room for them beside the agent tokens it holds: at most {TOKENS_MAX}, in {FILE_MAX} bytes")));
    };
    let Some((text, variables)) = with_credentials(text, &req.credentials) else {
        return Err(refused("full", format!("{ENV_FILE} has no room for them beside the credentials it holds: at most {CREDENTIALS_MAX}, in {FILE_MAX} bytes")));
    };
    if !(puts.is_empty() && req.credentials.is_empty()) && text != old {
        replace(&git_dir.join(NEW_FILE), &project.file(), &text).map_err(|e| failed(&format!("writing {ENV_FILE}"), &e))?;
    }
    Ok(names.into_iter().chain(variables).collect())
}

/// `text` with `puts` in it and their lines' names; `None` when it has no room for them and for the lines of `later`.
fn placed(text: &str, puts: &[Put], later: &[String], now: u64) -> Option<(String, Vec<String>)> {
    let (mut text, mut names) = (text.to_string(), Vec::with_capacity(puts.len()));
    for p in puts {
        let name = match p.place {
            Place::Named => p.name.clone(),
            Place::Free => free_name(&read(&text), &p.name, &p.token, now),
        };
        text = upsert(&text, &[(name.clone(), p.token.clone())]);
        names.push(name);
    }
    let lines = read(&text);
    let there = |name: &String| lines.iter().any(|l| l.name == *name);
    let more = later.iter().filter(|name| !there(name)).count();
    let fits = names.iter().all(there) && lines.len() + more <= TOKENS_MAX && text.len() + more * (TOKEN_MAX + NAME_MAX + 16) <= FILE_MAX;
    fits.then_some((text, names))
}

/// `text` with the credentials `puts` in it, and their variables; `None` when it has no room for them.
fn with_credentials(mut text: String, puts: &[PutCredential]) -> Option<(String, Vec<String>)> {
    let there = |text: &str, name: &str| credentials::read(text).iter().any(|(v, _)| v == name);
    for p in puts {
        if p.place == Place::Named || !there(&text, &p.name) {
            text = credentials::upsert(&text, &p.name, &p.value);
        }
    }
    let fits = puts.iter().all(|p| there(&text, &p.name)) && text.len() <= FILE_MAX;
    fits.then(|| (text, puts.iter().map(|p| p.name.clone()).collect()))
}

/// The line for a token without a name of its own ([`Place::Free`]).
fn free_name(lines: &[AgentLine], want: &str, token: &str, now: u64) -> String {
    if let Some(l) = lines.iter().find(|l| l.token == token) {
        return l.name.clone();
    }
    let busy = |name: &str| lines.iter().any(|l| l.name == name && l.claims.exp > now);
    let mut name = want.to_string();
    let mut n = 2;
    while busy(&name) {
        let tail = format!("_{n}");
        name = format!("{}{tail}", &want[..want.len().min(NAME_MAX - tail.len())]);
        n += 1;
    }
    name
}

/// `Ok` when git leaves the project's `.env` alone on every branch: it tracks no such file, and the repository's own exclude
/// list names it. Asked as the snapshots of the work tree ask it, without the user's own git settings.
fn ignored(root: &Path, git_dir: &Path) -> Result<(), Reply> {
    let ask = |args: &[&str]| {
        let mut git = std::process::Command::new("git");
        git.arg("-C").arg(root).args(args).arg("--").arg(ENV_FILE);
        git.env_remove("GIT_DIR").env_remove("GIT_WORK_TREE").env_remove("GIT_INDEX_FILE").env("GIT_CONFIG_GLOBAL", "/dev/null");
        git.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        match git.status().map(|s| s.code()) {
            Ok(Some(n @ (0 | 1))) => Ok(n == 0),
            Ok(code) => Err(refused("git", format!("git {} ended with {}", args[0], code.map_or("a signal".to_string(), |c| c.to_string())))),
            Err(e) => Err(failed("git", &e)),
        }
    };
    if ask(&["ls-files", "--error-unmatch"])? {
        return Err(refused("tracked", format!("git tracks {ENV_FILE} in this project, so what goes there would get into a commit: take it out of git first (git rm --cached {ENV_FILE}, then a commit)")));
    }
    exclude(&git_dir.join(EXCLUDE_FILE)).map_err(|e| failed("git's exclude list", &e))?;
    if !ask(&["check-ignore", "-q"])? {
        return Err(refused("not_ignored", format!("git does not ignore {ENV_FILE} in this project: take the rule that brings it back (!{ENV_FILE}) out of its .gitignore first")));
    }
    Ok(())
}

/// [`EXCLUDE_LINE`] in the repository's exclude list, once.
fn exclude(list: &Path) -> std::io::Result<()> {
    let old = match std::fs::read(list) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        r => r?,
    };
    if old.split(|b| *b == b'\n').any(|l| l == EXCLUDE_LINE.as_bytes()) {
        return Ok(());
    }
    if let Some(dir) = list.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let start = if old.is_empty() || old.ends_with(b"\n") { "" } else { "\n" };
    std::fs::OpenOptions::new().append(true).create(true).open(list)?.write_all(format!("{start}{EXCLUDE_LINE}\n").as_bytes())
}

/// The file's text for a change: a missing one is empty. Stricter than a read ([`Project`]): no symlink at all, since the
/// change replaces the name, and nothing but UTF-8, since every other line goes back as it was.
fn own_text(project: &Project) -> Result<String, Reply> {
    let path = project.file();
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(failed(ENV_FILE, &e)),
        Ok(m) if m.file_type().is_symlink() => return Err(refused("symlink", format!("{} is a symlink: tokens and credentials go only into a file of its own", path.display()))),
        Ok(m) if !m.is_file() => return Err(refused("not_a_file", format!("{} is not a regular file", path.display()))),
        Ok(_) => {}
    }
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path).map_err(|e| failed(ENV_FILE, &e))?;
    let mut bytes = Vec::new();
    file.take(FILE_MAX as u64 + 1).read_to_end(&mut bytes).map_err(|e| failed(ENV_FILE, &e))?;
    if bytes.len() > FILE_MAX {
        return Err(refused("full", format!("{} is over {FILE_MAX} bytes", path.display())));
    }
    String::from_utf8(bytes).map_err(|_| refused("not_text", format!("{} is not UTF-8 text", path.display())))
}

/// The lock of a change, held until the file is dropped.
fn lock(path: &Path) -> Result<std::fs::File, Reply> {
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e| failed("the lock", &e))?;
    let until = Instant::now() + LOCK_WAIT;
    loop {
        // SAFETY: flock(2) on a descriptor this function owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        if Instant::now() >= until {
            return Err(refused("busy", format!("another change of {ENV_FILE} is under way")));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `text` at `to`, by way of `new` (what a run that died left there goes first): whoever reads `to` sees the old file or the
/// whole new one.
fn replace(new: &Path, to: &Path, text: &str) -> std::io::Result<()> {
    match std::fs::remove_file(new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let write = || {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(new)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(new, to)
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(new);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::testing::value;
    use crate::tokens::testing::token;
    use ai_env_worker::agent_env::line;
    use std::os::unix::fs::PermissionsExt as _;

    const NOW: u64 = 1_800_000_000;

    fn git(top: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(top)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// A real repository that ignores `.env`, whose `.env` holds `text` (`None`: no file).
    fn checkout(text: Option<&str>) -> (tempfile::TempDir, Project) {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        std::fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
        if let Some(t) = text {
            std::fs::write(dir.path().join(ENV_FILE), t).unwrap();
        }
        let project = Project::around(dir.path());
        (dir, project)
    }

    fn put(name: &str, token: &str, place: Place) -> Put {
        Put { name: name.into(), token: token.into(), place }
    }

    /// [`super::set`] for tokens alone.
    fn set(project: &Project, puts: &[Put], later: &[String], now: u64) -> Result<Vec<String>, Reply> {
        super::set(project, &SetRequest { tokens: puts.to_vec(), names: later.to_vec(), credentials: Vec::new() }, now)
    }

    fn code(r: Result<Vec<String>, Reply>, tokens: &[&str]) -> String {
        let Err(Reply::Refused { code, message }) = r else { panic!("not refused: {r:?}") };
        assert!(tokens.iter().all(|t| t.split('.').all(|part| !message.contains(&part[..24]))), "{message}");
        code
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| (*n).to_string()).collect()
    }

    /// A set makes the file, 0600, or changes the token lines of the one there and no other byte; the MCP server reads
    /// what it set; nothing of the change stays behind; a read answers the token lines alone.
    #[test]
    fn a_set_changes_the_token_lines_alone() {
        let (one, two) = (token("app-logs", "read", NOW + 60, 1), token("shop-api", "get", NOW + 90, 2));
        let (dir, p) = checkout(None);
        let file = dir.path().join(ENV_FILE);
        assert_eq!(set(&p, &[put("ONE", &one, Place::Named)], &[], NOW), Ok(names(&["ONE"])));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), line("ONE", &one) + "\n");
        std::fs::write(&file, format!("MODE='x'\r\n{}\nLAST=1", line("ONE", "cut"))).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(set(&p, &[put("ONE", &two, Place::Named), put("TWO", &one, Place::Free)], &[], NOW), Ok(names(&["ONE", "TWO"])));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("MODE='x'\r\n{}\nLAST=1\n{}\n", line("ONE", &two), line("TWO", &one)));
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777, 0o600);
        assert!(!dir.path().join(".git").join(NEW_FILE).exists());
        assert_eq!(p.for_call("shop-api", "get", None, NOW).unwrap().token.0, two);

        std::fs::write(&file, format!("{}{}\n", std::fs::read_to_string(&file).unwrap(), line("CUT", &one[..4_000]))).unwrap();
        let held = answer(Op::Read, &p, &mut std::io::empty(), NOW);
        assert_eq!(held, Reply::Held { lines: vec![Line { name: "ONE".into(), token: two.clone() }, Line { name: "TWO".into(), token: one.clone() }], damaged: names(&["CUT"]), credentials: Vec::new() });
        assert!(!format!("{held:?} {:?}", put("ONE", &one, Place::Named)).contains(&one[..24]), "Debug holds no token");
    }

    /// Refused, the file as it was: git would add it, or tracks it; a symlink, inside the project too; a directory;
    /// bytes that are no text; no checkout; a value that is no token; a full file.
    #[test]
    fn a_set_is_refused_where_a_token_could_leak_or_a_line_be_lost() {
        let one = token("app-logs", "read", NOW + 60, 1);
        let ask = |p: &Project| code(set(p, &[put("ONE", &one, Place::Named)], &[], NOW), &[&one]);
        let (dir, p) = checkout(None);
        let file = dir.path().join(ENV_FILE);
        std::fs::write(dir.path().join(".gitignore"), "!.env\n").unwrap();
        assert_eq!(ask(&p), "not_ignored", "a rule brings it back");
        std::fs::write(&file, "MODE=1\n").unwrap();
        git(dir.path(), &["add", ENV_FILE]);
        std::fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
        assert_eq!(ask(&p), "tracked");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "MODE=1\n");

        let (dir, p) = checkout(None);
        let file = dir.path().join(ENV_FILE);
        std::fs::write(dir.path().join("other"), "MODE=1\n").unwrap();
        std::os::unix::fs::symlink("other", &file).unwrap();
        assert_eq!(ask(&p), "symlink");
        assert_eq!(std::fs::read_to_string(dir.path().join("other")).unwrap(), "MODE=1\n");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert_eq!(ask(&p), "not_a_file");
        std::fs::remove_dir(&file).unwrap();
        std::fs::write(&file, b"A=\xff\n").unwrap();
        assert_eq!(ask(&p), "not_text");

        let bare = tempfile::tempdir().unwrap();
        assert_eq!(ask(&Project::around(bare.path())), "no_checkout");
        assert_eq!(code(set(&p, &[put("ONE", &one[..500], Place::Named)], &[], NOW), &[&one]), "bad_token");
        assert_eq!(code(set(&p, &[put("one", &one, Place::Named)], &[], NOW), &[&one]), "bad_request");
        let full: String = (0..TOKENS_MAX).map(|i| line(&format!("N{i}"), &one) + "\n").collect();
        let (_dir, p) = checkout(Some(&full));
        assert_eq!(ask(&p), "full");
        assert_eq!(set(&p, &[put("N3", &one, Place::Named)], &[], NOW), Ok(names(&["N3"])));
    }

    /// A free name is the line that holds the token already, the wanted one when its line is missing or its token ended,
    /// and else the next number: a token a chat brings along never replaces one that is good.
    #[test]
    fn a_free_name_leaves_a_good_line_alone() {
        let (old, new, gone) = (token("app-logs", "read", NOW + 60, 1), token("app-logs", "read", NOW + 90, 2), token("app-logs", "read", NOW - 1, 3));
        let (dir, p) = checkout(Some(&(line("APP_LOGS", &old) + "\n")));
        let free = |t: &str| set(&p, &[put("APP_LOGS", t, Place::Free)], &[], NOW).unwrap().remove(0);
        assert_eq!((free(&old), free(&new), free(&new)), ("APP_LOGS".to_string(), "APP_LOGS_2".to_string(), "APP_LOGS_2".to_string()));
        assert_eq!(std::fs::read_to_string(dir.path().join(ENV_FILE)).unwrap(), format!("{}\n{}\n", line("APP_LOGS", &old), line("APP_LOGS_2", &new)));
        let (_dir, p) = checkout(Some(&(line("APP_LOGS", &gone) + "\n")));
        assert_eq!(set(&p, &[put("APP_LOGS", &new, Place::Free)], &[], NOW), Ok(names(&["APP_LOGS"])));
        let long = "A".repeat(NAME_MAX);
        assert_eq!(free_name(&read(&line(&long, &old)), &long, &new, NOW), format!("{}_2", &long[..NAME_MAX - 2]));
    }

    /// From the first token on git leaves the file alone on every branch and for every tool: the repository's own list names it,
    /// once, whatever the user's git settings say.
    #[test]
    fn a_set_keeps_the_file_out_of_git_on_every_branch() {
        let one = token("app-logs", "read", NOW + 60, 1);
        let (dir, p) = checkout(None);
        std::fs::remove_file(dir.path().join(".gitignore")).unwrap();
        let list = dir.path().join(".git").join(EXCLUDE_FILE);
        std::fs::write(&list, "*.log").unwrap();
        for _ in 0..2 {
            assert_eq!(set(&p, &[put("ONE", &one, Place::Named)], &[], NOW), Ok(names(&["ONE"])));
        }
        assert_eq!(std::fs::read_to_string(&list).unwrap(), "*.log\n/.env\n");
        let out = std::process::Command::new("git").args(["ls-files", "--others", "--exclude-standard"]).current_dir(dir.path()).env("GIT_CONFIG_GLOBAL", "/dev/null").output().unwrap();
        assert!(out.status.success() && out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
        std::fs::remove_dir_all(list.parent().unwrap()).unwrap();
        assert_eq!(set(&p, &[put("ONE", &one, Place::Named)], &[], NOW), Ok(names(&["ONE"])), "a repository without the list");
    }

    /// A full file loses its ended tokens and no other line; one that is full of good ones is refused, and so is the question
    /// for lines it has no room for.
    #[test]
    fn ended_tokens_make_room() {
        let (one, gone) = (token("app-logs", "read", NOW + 60, 1), token("app-logs", "read", NOW, 2));
        let of = |ended: usize| (0..TOKENS_MAX).map(|i| line(&format!("N{i}"), if i < ended { &gone } else { &one }) + "\n").collect::<String>() + "MODE=1\n";
        let ask = |p: &Project, later: &[&str]| set(p, &[], &names(later), NOW).map_err(|r| code(Err(r), &[&one, &gone]));
        let (dir, p) = checkout(Some(&of(2)));
        let text = || std::fs::read_to_string(dir.path().join(ENV_FILE)).unwrap();
        assert_eq!((ask(&p, &["A", "B"]), ask(&p, &["A", "B", "N5"]), ask(&p, &["A", "B", "C"])), (Ok(names(&[])), Ok(names(&[])), Err("full".to_string())));
        assert_eq!(text(), of(2), "a question changes nothing");
        assert_eq!(set(&p, &[put("A", &one, Place::Named), put("B", &one, Place::Named)], &[], NOW), Ok(names(&["A", "B"])));
        let good = of(2).lines().skip(2).map(|l| format!("{l}\n")).collect::<String>();
        assert_eq!(text(), format!("{good}{}\n{}\n", line("A", &one), line("B", &one)));
        assert_eq!((ask(&p, &["C"]), ask(&p, &["A"])), (Err("full".to_string()), Ok(names(&[]))));
    }

    /// A request without a token writes nothing, and is refused where a token would be.
    #[test]
    fn an_empty_request_asks_whether_a_token_would_be_taken() {
        let ask = |p: &Project| answer(Op::Set, p, &mut std::io::Cursor::new("{\"tokens\":[]}"), NOW);
        let (dir, p) = checkout(None);
        assert_eq!(ask(&p), Reply::Set { names: Vec::new() });
        assert!(!dir.path().join(ENV_FILE).exists(), "no file of its own");
        std::fs::write(dir.path().join(".gitignore"), "!.env\n").unwrap();
        let Reply::Refused { code, .. } = ask(&p) else { panic!("a file git would add") };
        assert_eq!(code, "not_ignored");
    }

    fn credential(name: &str, value: &str, place: Place) -> PutCredential {
        PutCredential { name: name.into(), value: value.into(), place }
    }

    fn set_credentials(p: &Project, puts: &[PutCredential]) -> Result<Vec<String>, Reply> {
        super::set(p, &SetRequest { credentials: puts.to_vec(), ..SetRequest::default() }, NOW)
    }

    /// Credentials go into the file as tokens do: the owner's replaces the line of its name, one a chat brings along leaves the
    /// line that is there; both kinds in one request are one change; a read answers them beside the tokens and no other line.
    #[test]
    fn credentials_go_into_the_file_and_come_back() {
        use std::os::unix::fs::PermissionsExt as _;
        let (one, [a, b, c]) = (token("app-logs", "read", NOW + 60, 1), [value(2), value(2), value(3)]);
        let (dir, p) = checkout(Some("MODE='x'\nPLAIN_SECRET=1\n"));
        let text = || std::fs::read_to_string(dir.path().join(ENV_FILE)).unwrap();
        let both = SetRequest { tokens: vec![put("ONE", &one, Place::Named)], names: Vec::new(), credentials: vec![credential("AI_DOCKER_GIT_A", &a, Place::Free), credential("AI_DOCKER_REGISTRY_B", &c, Place::Named)] };
        assert_eq!(super::set(&p, &both, NOW), Ok(names(&["ONE", "AI_DOCKER_GIT_A", "AI_DOCKER_REGISTRY_B"])));
        assert_eq!(text(), format!("MODE='x'\nPLAIN_SECRET=1\n{}\nAI_DOCKER_GIT_A=\"{a}\"\nAI_DOCKER_REGISTRY_B=\"{c}\"\n", line("ONE", &one)));
        assert_eq!(std::fs::metadata(dir.path().join(ENV_FILE)).unwrap().permissions().mode() & 0o7777, 0o600);
        assert_eq!(set_credentials(&p, &[credential("AI_DOCKER_GIT_A", &b, Place::Free)]), Ok(names(&["AI_DOCKER_GIT_A"])));
        assert!(text().contains(&a) && !text().contains(&b), "a line that is there already stays");
        assert_eq!(set_credentials(&p, &[credential("AI_DOCKER_GIT_A", &b, Place::Named)]), Ok(names(&["AI_DOCKER_GIT_A"])));
        assert!(text().contains(&b) && !text().contains(&a));
        let held = answer(Op::Read, &p, &mut std::io::empty(), NOW);
        let lines = vec![Credential { name: "AI_DOCKER_GIT_A".into(), value: b.clone() }, Credential { name: "AI_DOCKER_REGISTRY_B".into(), value: c.clone() }];
        assert_eq!(held, Reply::Held { lines: vec![Line { name: "ONE".into(), token: one }], damaged: Vec::new(), credentials: lines });
        assert!(!format!("{held:?} {both:?}").contains(&a[..12]) && !format!("{held:?}").contains(&b[..12]), "Debug holds no value");
        // The place of a line without a value is free.
        std::fs::write(dir.path().join(ENV_FILE), "AI_DOCKER_GIT_A=\n").unwrap();
        assert_eq!(set_credentials(&p, &[credential("AI_DOCKER_GIT_A", &b, Place::Free)]), Ok(names(&["AI_DOCKER_GIT_A"])));
        assert_eq!(text(), format!("AI_DOCKER_GIT_A=\"{b}\"\n"));
    }

    /// The same refusals as for a token, the file as it was, and none for what is no credential; its text holds no value.
    #[test]
    fn a_credential_is_refused_where_it_could_leak_or_is_none() {
        let ask = |p: &Project, puts: &[PutCredential]| match set_credentials(p, puts) {
            Err(Reply::Refused { code, message }) => {
                assert!(puts.iter().all(|c| c.value == " " || !message.contains(&c.value)), "{message}");
                code
            }
            other => panic!("not refused: {other:?}"),
        };
        let good = [credential("AI_DOCKER_GIT_A", &value(2), Place::Named)];
        let (dir, p) = checkout(Some("MODE=1\n"));
        for (name, bad) in [("AI_DOCKER_GIT_a", value(1)), ("AI_ENV_JWT_A", value(1)), ("PATH", value(1)), ("AI_DOCKER_GIT_A", format!("{}\nPATH=x", value(1))), ("AI_DOCKER_GIT_A", "x".repeat(VALUE_MAX + 1)), ("AI_DOCKER_GIT_A", " ".into())] {
            assert_eq!(ask(&p, &[good[0].clone(), credential(name, &bad, Place::Named)]), "bad_credential", "{name}, {} bytes", bad.len());
        }
        std::fs::write(dir.path().join(".gitignore"), "!.env\n").unwrap();
        assert_eq!(ask(&p, &good), "not_ignored");
        assert_eq!(std::fs::read_to_string(dir.path().join(ENV_FILE)).unwrap(), "MODE=1\n");
        let full: String = (0..CREDENTIALS_MAX).map(|i| credentials::line(&format!("AI_DOCKER_SECRET_N{i}"), "x") + "\n").collect();
        let (dir, p) = checkout(Some(&full));
        assert_eq!(ask(&p, &good), "full");
        assert_eq!(std::fs::read_to_string(dir.path().join(ENV_FILE)).unwrap(), full);
        assert!(set_credentials(&p, &[credential("AI_DOCKER_SECRET_N3", &value(1), Place::Named)]).is_ok(), "one of its own lines");
        let one = token("app-logs", "read", NOW + 60, 1);
        assert_eq!(set(&p, &[put("ONE", &one, Place::Named)], &[], NOW), Ok(names(&["ONE"])), "the tokens have places of their own");
    }

    /// The longest request there may be is read whole.
    #[test]
    fn every_line_a_file_may_hold_fits_one_request() {
        let long = "\"".repeat(VALUE_MAX);
        let (one, name) = (token("app-logs", "read", NOW + 60, 1), |i: usize, prefix: &str| format!("{prefix}{i:0>width$}", width = NAME_MAX));
        let req = SetRequest {
            tokens: (0..TOKENS_MAX).map(|i| put(&name(i, ""), &one, Place::Named)).collect(),
            names: Vec::new(),
            credentials: (0..CREDENTIALS_MAX).map(|i| credential(&name(i, "AI_DOCKER_REGISTRY_"), &long, Place::Named)).collect(),
        };
        let bytes = serde_json::to_vec(&req).unwrap();
        assert!(bytes.len() + TOKENS_MAX * (TOKEN_MAX - one.len()) <= REQUEST_MAX, "{} of {REQUEST_MAX}", bytes.len());
        let (_dir, p) = checkout(None);
        let Reply::Set { names } = answer(Op::Set, &p, &mut std::io::Cursor::new(bytes), NOW) else { panic!("refused") };
        assert_eq!(names.len(), TOKENS_MAX + CREDENTIALS_MAX);
        assert!(credentials::read(&std::fs::read_to_string(p.file()).unwrap()).iter().all(|(_, v)| *v == long));
    }

    /// A request that is no JSON of this command is refused with a fixed text, and the lock has an end.
    #[test]
    fn a_bad_request_and_a_held_lock_are_refused() {
        let one = token("app-logs", "read", NOW + 60, 1);
        let (dir, p) = checkout(None);
        let say = |text: String| match answer(Op::Set, &p, &mut std::io::Cursor::new(text), NOW) {
            Reply::Refused { code, message } => (code, message),
            other => panic!("{other:?}"),
        };
        for text in [format!("{{\"tokens\":[{{\"name\":\"ONE\",\"token\":\"{one}\"}}]}}"), one.clone(), "x".repeat(REQUEST_MAX + 1)] {
            let (code, message) = say(text);
            assert!(code == "bad_request" && !message.contains(&one[..24]), "{message}");
        }
        let held = lock(&dir.path().join(".git").join(LOCK_FILE)).unwrap();
        assert_eq!(code(set(&p, &[put("ONE", &one, Place::Named)], &[], NOW), &[&one]), "busy");
        drop(held);
        assert!(set(&p, &[put("ONE", &one, Place::Named)], &[], NOW).is_ok());
    }
}
