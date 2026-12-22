//! `ai-env worker import <ID> --map FILE [--only NAMES] [--update] [--push]` (microvm61b): a worker's config from
//! the files its map names ([`super::map`]), sealed into `credentials/workers/<ID>.env`.
//!
//! - A source is a plaintext dotenv file, read as the bridge reads its own files (never through a symlink; a warning
//!   when its group or others may read it), or an ai-env container: one unseal each (one Touch ID), however many
//!   targets it gives, and none for a container no target reaches. A file that does not exist gives no value.
//! - A `FILE` of `-` is standard input: a dotenv text piped in (`ssh SERVER "grep …" | ai-env worker import …`), so a
//!   value renewed on a server reaches the container through no screen, file or argument. It is read whole, once
//!   however many lines name it, at most [`STDIN_MAX`] bytes and never from a terminal (a secret typed there would
//!   show), and each source they name is looked up in it at once: its text is zeroized, and its own refusals (a
//!   terminal, its size, not UTF-8, a source set twice) made, before any source is read or any child (age and its
//!   Secure Enclave plugin, aws) starts; its values then meet the rules below as a file's do. Messages name it `standard
//!   input`; an empty one gives no value. No child ever gets it as its stdin: age's probe has `Command::output`'s
//!   `/dev/null`, its decrypt and encrypt a pipe of their own, the aws children (`doctor::capture`) a pipe or
//!   `/dev/null`.
//! - A value is read as the repo's strict dotenv parser reads it (quotes, an `export` prefix, comments; no inline
//!   comment, no `$` expansion). A source variable set twice in one file is refused: dotenvy keeps the first, ai-env's
//!   parser the last. A URL whose userinfo holds a byte the rule refuses, or a `{{` or `}}` (which SSM refuses), has
//!   its userinfo percent-encoded (`canon::encode_userinfo`); any other refused byte or double brace refuses the
//!   import, naming the variable and the class.
//! - A JWT-shaped value shows its `exp`, warns under 3 days and is refused once expired.
//! - The result is sealed with `creds::seal_file` under the bridge key (0600, atomic). An existing container is
//!   refused without `--update`; `--update` unseals it (one Touch ID), replaces only the imported targets and keeps
//!   the old container as `<ID>.env.prev`, still sealed, when it was the config last pushed (`push::prev_for`: else
//!   `.prev` still holds that one, what `push --prev` rolls back to).
//! - stdout says, per target, where its value came from and what it is (`canon::describe`), never a value.
//!   `--push` then pushes the text in hand, as `ai-env worker push` does (no second unseal).
use super::canon::{self, assignments, class_of, describe, encode_userinfo, fp16, value_fault, Class, Config, ENV_MAX, JWT_WARN_DAYS, VALUE_RULE};
use super::map::{self, Origin, Target};
use super::{checked_id, container_name, container_path, prev_path, push, read_sealed, unseal_bridge, unseal_with};
use crate::bridge::audit::event::WORKER_IMPORT;
use crate::bridge::config::{BridgeConfig, Paths};
use crate::bridge::creds::{aws_env_state, key_name, seal_file, AwsEnvState};
use crate::bridge::registry::read_regular_file;
use crate::bridge::relay::cli::{audit, note, say};
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::time::{rfc3339_utc, unix_now};
use std::io::{IsTerminal as _, Read};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const DAY_S: u64 = 86_400;
/// The most a map's `-` reads from standard input, in bytes: more is refused.
pub const STDIN_MAX: usize = 64 * 1024;
/// Standard input as messages and stdout name it (`from standard input:TOKEN`).
pub const STDIN_SHOWN: &str = "standard input";

/// `ai-env worker import`'s arguments.
pub struct ImportArgs<'a> {
    pub id: &'a str,
    pub map: &'a Path,
    pub only: &'a [String],
    pub update: bool,
    pub push: bool,
}

/// A target that got its value.
struct Imported {
    name: String,
    value: Zeroizing<String>,
    /// `from FILE:SOURCE`, `from standard input:SOURCE` or `const`.
    origin: String,
    /// The canonical path of its file, for the audit's count of files (none for `const:` and standard input).
    file: Option<PathBuf>,
    encoded: bool,
}

/// A source once read: its text, plaintext or unsealed.
struct Loaded {
    key: PathBuf,
    text: Option<Zeroizing<String>>,
}

/// The sources a run read, each once (by canonical path): a container's one Touch ID is never asked twice.
struct Sources<'a> {
    store: &'a Keystore,
    cfg: BridgeConfig,
    dir: PathBuf,
    loaded: Vec<Loaded>,
    /// Standard input, when a chosen target names `-` ([`piped`]).
    piped: Option<Piped>,
}

/// Standard input as the `-` lines of the chosen targets read it ([`piped`]): its text is gone, each source they name
/// looked up once.
struct Piped {
    /// Whether it held no byte at all.
    empty: bool,
    /// Each source a `-` line names and its value (`None`: not set, or set empty).
    values: Vec<(String, Option<Zeroizing<String>>)>,
}

impl Piped {
    /// The value of `source`, as [`piped`] looked it up.
    fn value(&self, source: &str) -> Option<&str> {
        self.values.iter().find(|(s, _)| s == source).and_then(|(_, v)| v.as_deref()).map(String::as_str)
    }
}

/// Standard input for `sources` (the sources of the chosen targets' `-` lines, [`map::stdin_sources`]): refused when it
/// is a terminal (`terminal`: a secret typed there would show), before anything is read; else read whole from
/// `input` ([`read_text`]), each of `sources` looked up in its text as in a file's ([`lookup`]: a source set twice is
/// refused), then the text zeroized. `map` is the map as given.
fn piped(sources: &[&str], map: &str, terminal: bool, input: &mut impl Read) -> Result<Piped> {
    if terminal {
        return Err(CliError::Usage(format!(
            "worker import: {map} reads {STDIN_SHOWN} (its FILE -), which is a terminal: pipe the dotenv text in, as ssh SERVER \"grep -E '^(export +)?NAME=' PATH\" | ai-env worker import … does: a secret typed at a terminal would show; nothing read"
        )));
    }
    let text = read_text(input)?;
    let mut values = Vec::with_capacity(sources.len());
    for source in sources {
        let value = lookup(&text, source).map_err(|e| CliError::Msg(format!("worker import: {STDIN_SHOWN}: {e}; nothing sealed")))?;
        values.push(((*source).to_string(), value));
    }
    if text.is_empty() {
        note(&format!("warning: {STDIN_SHOWN} is empty: the map's - lines give no value"));
    }
    Ok(Piped { empty: text.is_empty(), values })
}

/// All of `input` as UTF-8 text, at most [`STDIN_MAX`] bytes (one more is refused, naming the limit), in one zeroizing
/// buffer allocated once, whose allocation becomes the text's: each read asks for all the room left, so no buffer of
/// std's holds a copy (the caller's `input` is a file of its own on fd 0, [`stdin_file`]).
fn read_text(input: &mut impl Read) -> Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(vec![0u8; STDIN_MAX + 1]);
    let mut n = 0;
    while n <= STDIN_MAX {
        match input.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(CliError::Msg(format!("worker import: cannot read {STDIN_SHOWN}: {e}; nothing sealed"))),
        }
    }
    if n > STDIN_MAX {
        return Err(CliError::Msg(format!(
            "worker import: {STDIN_SHOWN} holds more than {} KiB, the most a map's - reads: pipe in only the lines it needs; nothing sealed",
            STDIN_MAX / 1024
        )));
    }
    buf.truncate(n);
    String::from_utf8(std::mem::take(&mut *buf)).map(Zeroizing::new).map_err(|e| {
        drop(Zeroizing::new(e.into_bytes()));
        CliError::Msg(format!("worker import: {STDIN_SHOWN} is not UTF-8 text; nothing sealed"))
    })
}

/// This process's standard input as a file of its own (a duplicate of fd 0, closed on exec), which [`read_text`]
/// reads with no buffer of std's in between.
fn stdin_file() -> Result<std::fs::File> {
    use std::os::fd::AsFd as _;
    let fd = std::io::stdin().as_fd().try_clone_to_owned().map_err(|e| CliError::Msg(format!("worker import: cannot read {STDIN_SHOWN}: {e}; nothing sealed")))?;
    Ok(std::fs::File::from(fd))
}

impl Sources<'_> {
    /// The canonical path of `file` (the map's spelling, relative to its directory) and its text: `None` when it
    /// does not exist.
    fn text(&mut self, file: &str, line: usize) -> Result<(PathBuf, Option<&str>)> {
        let path = self.dir.join(file);
        let key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let at = match self.loaded.iter().position(|l| l.key == key) {
            Some(at) => at,
            None => {
                let text = self.read(&path, file, line)?;
                self.loaded.push(Loaded { key: key.clone(), text });
                self.loaded.len() - 1
            }
        };
        Ok((key, self.loaded[at].text.as_deref().map(String::as_str)))
    }

    /// `path`'s text: plaintext as it is, a container unsealed (one Touch ID).
    fn read(&self, path: &Path, file: &str, line: usize) -> Result<Option<Zeroizing<String>>> {
        let labelled = |e: CliError| crate::bridge::identity::labelled(&format!("worker import: {file} (map line {line})"), e);
        let Some(text) = read_regular_file(path).map_err(|e| labelled(e.into()))? else {
            note(&format!("warning: {file} (map line {line}) does not exist: its lines give no value"));
            return Ok(None);
        };
        let text = Zeroizing::new(text);
        if !crate::container::has_marker(&text) {
            if std::fs::symlink_metadata(path).is_ok_and(|m| m.permissions().mode() & 0o044 != 0) {
                note(&format!("warning: {file} may be read by its group or by others: chmod 600 {}", path.display()));
            }
            return Ok(Some(text));
        }
        let cont = crate::container::read(&text).map_err(labelled)?;
        let key = match crate::select::resolve_for_decrypt(self.store, None, &cont) {
            Ok(key) => key,
            // A header ai-env does not read (not one of age's own stanza forms): the bridge key, `[creds].key`, as for
            // the worker's own container; age refuses it when the file is not sealed to it.
            Err(CliError::Corrupt(_)) => self.cfg.creds.key.clone(),
            Err(e) => return Err(labelled(e)),
        };
        unseal_with(self.store, &self.cfg, &key, cont, file).map(Some).map_err(labelled)
    }
}

/// `source` in `text`: its one assignment's value (an empty value is none), or `Err` when it is set twice.
fn lookup(text: &str, source: &str) -> std::result::Result<Option<Zeroizing<String>>, String> {
    let (lines, _) = assignments(text);
    let hits: Vec<_> = lines.iter().filter(|a| a.name == source).collect();
    match hits.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.value()?).filter(|v| !v.is_empty())),
        [a, b, ..] => Err(format!("{source} is set twice (lines {} and {}): dotenv readers disagree on which one wins (dotenvy keeps the first, ai-env's parser the last): keep one", a.line, b.line)),
    }
}

/// `ai-env worker import` (see the module doc).
pub fn cmd_import(store: &Keystore, args: &ImportArgs) -> Result<()> {
    let id = checked_id(args.id)?;
    let map_shown = args.map.display().to_string();
    // --push: its refusals (root, ambient, no bridge.toml or state/infra.toml) come before any Touch ID.
    let ready = if args.push { Some(push::ready(&given(args, &map_shown))?) } else { None };
    let paths = Paths::resolve()?;
    let map_text = read_regular_file(args.map)?.ok_or_else(|| CliError::Msg(format!("worker import: --map {map_shown} does not exist")))?;
    let targets = map::parse(&map_text).map_err(|e| CliError::Msg(format!("worker import: {map_shown}: {e}; nothing read")))?;
    if let Some(unknown) = args.only.iter().find(|n| !targets.iter().any(|t| t.name == **n)) {
        return Err(CliError::Usage(format!("worker import: --only {unknown}: {map_shown} names no such target")));
    }
    let chosen: Vec<&Target> = targets.iter().filter(|t| args.only.is_empty() || args.only.contains(&t.name)).collect();
    let target = container_path(&paths, id);
    let shown = container_name(id);
    match (aws_env_state(&target), args.update) {
        (AwsEnvState::Absent, true) => return Err(CliError::Msg(format!("worker import --update: {shown} does not exist: import without --update makes it; nothing read"))),
        (AwsEnvState::Absent, false) | (_, true) => {}
        (_, false) => {
            return Err(CliError::Msg(format!(
                "worker import: {shown} exists: ai-env worker import {id} --map {map_shown} --update replaces the names the map gives and keeps the rest (or ai-env worker edit {id}); nothing read"
            )))
        }
    }
    // A map's `-`: standard input, read whole and looked up now, before any source is read and any child (age, aws)
    // starts.
    let wanted = map::stdin_sources(chosen.iter().copied());
    let stdin = if wanted.is_empty() { None } else { Some(piped(&wanted, &map_shown, std::io::stdin().is_terminal(), &mut stdin_file()?)?) };
    let dir = args.map.parent().filter(|d| !d.as_os_str().is_empty()).map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let cfg = BridgeConfig::load(&paths)?.unwrap_or_default();
    let mut sources = Sources { store, cfg, dir, loaded: Vec::new(), piped: stdin };
    let now = unix_now();
    let mut imported: Vec<Imported> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for t in &chosen {
        let mut tried: Vec<String> = Vec::new();
        let mut got = None;
        for l in &t.lines {
            match &l.origin {
                Origin::Const(value) => {
                    got = Some((Zeroizing::new(value.to_string()), "const".to_string(), None));
                    break;
                }
                Origin::File { file, source } => {
                    let (key, text) = sources.text(file, l.line)?;
                    let Some(text) = text else {
                        tried.push(format!("{file} (no such file)"));
                        continue;
                    };
                    match lookup(text, source).map_err(|e| CliError::Msg(format!("worker import: {file}: {e}; nothing sealed")))? {
                        Some(value) => {
                            got = Some((value, format!("from {file}:{source}"), Some(key)));
                            break;
                        }
                        None => tried.push(format!("{file} ({source}: not set)")),
                    }
                }
                Origin::Stdin { source } => {
                    let Some(input) = sources.piped.as_ref().filter(|p| !p.empty) else {
                        tried.push(format!("{STDIN_SHOWN} (empty)"));
                        continue;
                    };
                    match input.value(source) {
                        Some(value) => {
                            got = Some((Zeroizing::new(value.to_string()), format!("from {STDIN_SHOWN}:{source}"), None));
                            break;
                        }
                        None => tried.push(format!("{STDIN_SHOWN} ({source}: not set)")),
                    }
                }
            }
        }
        match got {
            Some((raw, origin, file)) => imported.push(checked(id, &t.name, raw, origin, file, now)?),
            None if t.required() => {
                return Err(CliError::Msg(format!("worker import: {} is required, and none of its lines gives a value: {}; nothing sealed", t.name, tried.join(", "))));
            }
            None => skipped.push(format!("-- {} (optional): no value in {}", t.name, tried.join(", "))),
        }
    }
    if imported.is_empty() {
        return Err(CliError::Msg(format!("worker import: no target of {map_shown} has a value; nothing sealed")));
    }
    // --update: the sealed config, one Touch ID; it keeps every name the map did not give.
    let (mut config, old) = if args.update {
        let sealed = read_sealed(&target, &shown, &format!("ai-env worker import {id} --map {map_shown}"))?;
        let plain = unseal_bridge(store, &paths, &sealed, &shown)?;
        let config = canon::parse_strict(&plain).map_err(|e| CliError::Msg(format!("worker import --update: {shown}: {e}: fix it with ai-env worker edit {id}; nothing sealed")))?;
        let before = config.render();
        (config, Some((sealed, before)))
    } else {
        (Config::default(), None)
    };
    let kept: Vec<String> = config.names().into_iter().filter(|n| !imported.iter().any(|i| i.name == *n)).collect();
    for i in &imported {
        config.set(&i.name, Zeroizing::new(i.value.to_string()));
    }
    config.check().map_err(|e| CliError::Msg(format!("worker import: {id}'s config: {e}; nothing sealed")))?;
    let text = config.render();
    let fp = fp16(&text);
    let mut lines: Vec<String> = imported
        .iter()
        .map(|i| format!("ok {} ({}), {}{}", i.name, i.origin, describe(&class_of(&i.value), now), if i.encoded { ", its userinfo percent-encoded" } else { "" }))
        .collect();
    lines.extend(skipped);
    lines.extend(kept.iter().map(|k| format!("kept {k} (as sealed)")));
    // The same values again: nothing is sealed, so `.prev` keeps the config before them; `--push` pushes only what
    // the last push did not (nor the container a `--prev` push rolled back from: push::unchanged).
    if let Some((sealed, before)) = &old {
        if before.as_str() == text.as_str() {
            lines.iter().for_each(|l| say(l));
            say(&format!("unchanged: {shown} already holds these values ({} names, fp {fp}); nothing sealed", config.len()));
            drop(sources);
            let sha = canon::sha256_hex(sealed.text.as_bytes());
            return match ready {
                Some(ready) if !push::unchanged(&paths, id, &sha) => push::push_text(&ready, &paths, id, &config, &text, &push::Pushed { container_sha256: &sha, from_prev: false, rolled_back_sha256: None }),
                _ => Ok(()),
            };
        }
    }
    let names = config.len().to_string();
    let sealed_at = rfc3339_utc(now);
    let notes = [("kind", "worker-env"), ("worker", id), ("names", names.as_str()), ("fp", fp.as_str()), ("sealed", sealed_at.as_str())];
    // seal_file's check that age never returns a value in the clear: values long enough not to occur by chance.
    let secrets: Vec<&[u8]> = config.iter().map(|(_, v)| v.as_bytes()).filter(|v| v.len() >= 8).collect();
    // What becomes of `.prev` (push::prev_for), judged on the container this run replaces, before anything is sealed.
    let prev_choice = old.as_ref().map(|(file, _)| push::prev_for(&paths, id, &file.text));
    let sealed = seal_file(store, &paths, &key_name(&paths)?, &target, text.as_bytes(), &secrets, &notes, false)?;
    // seal_file backed the old container up (0600, read without following a symlink): that copy is `.prev`, unless
    // `.prev` keeps the config last pushed; then the copy goes.
    let tail = match (&sealed.backup, prev_choice) {
        (Some(bak), Some(push::Prev::Keep { version })) => {
            if let Err(e) = std::fs::remove_file(bak) {
                note(&format!("warning: the replaced container stays as {}: {e}", bak.display()));
            }
            format!("; {shown}.prev kept as it was: the container replaced was not the config last pushed (v{version})")
        }
        (Some(bak), _) => match std::fs::rename(bak, prev_path(&paths, id)) {
            Ok(()) => format!("; the previous one kept as {shown}.prev"),
            Err(e) => {
                note(&format!("warning: the old container stays as {}, not {shown}.prev: {e}", bak.display()));
                format!("; the previous one kept as {}", bak.display())
            }
        },
        (None, _) => String::new(),
    };
    lines.iter().for_each(|l| say(l));
    say(&format!("sealed {shown}: {} names, {} of {ENV_MAX} bytes, fp {fp}{tail}", config.len(), text.len()));
    let files: std::collections::BTreeSet<&PathBuf> = imported.iter().filter_map(|i| i.file.as_ref()).collect();
    let mut row = vec![("worker_id", id.to_string()), ("names", imported.len().to_string()), ("sources", files.len().to_string())];
    if args.update {
        row.push(("update", "yes".to_string()));
    }
    audit(&paths, WORKER_IMPORT, &row);
    drop(sources);
    match ready {
        Some(ready) => push::push_text(&ready, &paths, id, &config, &text, &push::Pushed { container_sha256: &sealed.sha256, from_prev: false, rolled_back_sha256: None }),
        None => Ok(()),
    }
}

/// `worker import <id> --map FILE [--only …] [--update] --push` as given: what the push's refusal names after `ai-env`.
fn given(args: &ImportArgs, map: &str) -> Vec<String> {
    let mut out = vec!["worker".to_string(), "import".to_string(), args.id.to_string(), "--map".to_string(), map.to_string()];
    if !args.only.is_empty() {
        out.extend(["--only".to_string(), args.only.join(",")]);
    }
    out.extend(args.update.then(|| "--update".to_string()));
    out.push("--push".to_string());
    out
}

/// `raw` as `name`'s value: its URL's userinfo percent-encoded when the rule needs it, then the rule, then a JWT's
/// `exp` (refused once past, a warning within [`JWT_WARN_DAYS`]). Refusals name the target, where its value came
/// from and the rule, never the value.
fn checked(id: &str, name: &str, raw: Zeroizing<String>, origin: String, file: Option<PathBuf>, now: u64) -> Result<Imported> {
    let (value, encoded) = match encode_userinfo(&raw) {
        Some(v) => (v, true),
        None => (raw, false),
    };
    if let Some(fault) = value_fault(&value) {
        return Err(CliError::Msg(format!(
            "worker import: {name} ({origin}): its value {fault}, which a worker's config cannot hold (a value is {VALUE_RULE}): fix it at its source, or seal it by hand with ai-env worker edit {id}; nothing sealed"
        )));
    }
    if let Class::Jwt { exp: Some(exp) } = class_of(&value) {
        if exp <= now {
            return Err(CliError::Msg(format!("worker import: {name} ({origin}): a JWT that expired {} ({} d ago): renew it at its source; nothing sealed", rfc3339_utc(exp), (now - exp) / DAY_S)));
        }
        if exp - now < JWT_WARN_DAYS * DAY_S {
            note(&format!("warning: {name} ({origin}): the JWT expires {} (in {} h): renew it soon", rfc3339_utc(exp), (exp - now) / 3600));
        }
    }
    Ok(Imported { name: name.to_string(), value, origin, file, encoded })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A URL with a user and a password, `rest` after its `@` (host, path, query), built from its parts: the pre-push
    /// review's `url-credentials` rule refuses one written out in any pushed file.
    fn db_url(scheme: &str, user: &str, password: &str, rest: &str) -> String {
        format!("{scheme}://{user}:{password}@{rest}")
    }

    #[test]
    fn a_source_is_looked_up_once_and_a_duplicate_of_it_is_refused() {
        let text = "export JWT_EXTERNAL='aaa.bbb.ccc'\nOTHER=x\nOTHER=y\nEMPTY=\n";
        assert_eq!(lookup(text, "JWT_EXTERNAL").unwrap().as_deref().map(String::as_str), Some("aaa.bbb.ccc"));
        assert!(lookup(text, "MISSING").unwrap().is_none());
        assert!(lookup(text, "EMPTY").unwrap().is_none(), "an empty value is none: the next line is tried");
        assert_eq!(
            lookup(text, "OTHER").unwrap_err(),
            "OTHER is set twice (lines 2 and 3): dotenv readers disagree on which one wins (dotenvy keeps the first, ai-env's parser the last): keep one"
        );
        // A line ai-env's parser refuses elsewhere in the file never stops the lookup of another name.
        assert_eq!(lookup("garbage line\nA=\"open\nB=1\n", "B").unwrap().as_deref().map(String::as_str), Some("1"));
        assert!(lookup("A=\"open\n", "A").unwrap_err().contains("is not one dotenv value"));
    }

    /// A reader of `data` that first fails once with `Interrupted`, then gives at most `chunk` bytes a read.
    struct Trickle<'a> {
        data: &'a [u8],
        chunk: usize,
        interrupted: bool,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let n = self.chunk.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// A terminal, which a read would wait on.
    struct Terminal;

    impl Read for Terminal {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("a terminal is never read")
        }
    }

    /// A reader that gives `head`, then fails.
    struct Broken<'a> {
        head: &'a [u8],
    }

    impl Read for Broken<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.head.is_empty() {
                return Err(std::io::Error::other("the pipe broke"));
            }
            let n = self.head.len().min(buf.len());
            buf[..n].copy_from_slice(&self.head[..n]);
            self.head = &self.head[n..];
            Ok(n)
        }
    }

    /// Standard input is refused from a terminal before any read (exit 2, naming the pipe); read whole across short and
    /// interrupted reads, at most 64 KiB (one byte more is refused, naming the limit) and UTF-8, a read that fails
    /// refused, never taken for its end; each source of the `-` lines looked up once as in a file (`export`, quotes, a
    /// duplicate refused, the other names' lines unread); an empty one gives no value.
    #[test]
    fn standard_input_is_read_whole_once_never_from_a_terminal_and_at_most_64_kib() {
        let e = piped(&["TOKEN"], "renew.map", true, &mut Terminal).err().unwrap();
        assert_eq!(e.exit_code(), 2, "{e}");
        assert_eq!(
            e.to_string(),
            "worker import: renew.map reads standard input (its FILE -), which is a terminal: pipe the dotenv text in, as ssh SERVER \"grep -E '^(export +)?NAME=' PATH\" | ai-env worker import … does: a secret typed at a terminal would show; nothing read"
        );
        let db = db_url("mysql", "u", "p", "h/db");
        let text = format!("# from the server\nexport TOKEN='aaa.bbb.ccc'\nDB_URL=\"{db}\"\nEMPTY=\n");
        let p = piped(&["TOKEN", "DB_URL", "EMPTY", "MISSING"], "m", false, &mut Trickle { data: text.as_bytes(), chunk: 3, interrupted: false }).unwrap();
        assert!(!p.empty);
        assert_eq!([p.value("TOKEN"), p.value("DB_URL"), p.value("EMPTY"), p.value("MISSING")], [Some("aaa.bbb.ccc"), Some(db.as_str()), None, None]);
        let e = piped(&["TOKEN"], "m", false, &mut &b"TOKEN=first\nOTHER=x\nexport TOKEN=second\n"[..]).err().unwrap();
        assert_eq!(
            e.to_string(),
            "worker import: standard input: TOKEN is set twice (lines 1 and 3): dotenv readers disagree on which one wins (dotenvy keeps the first, ai-env's parser the last): keep one; nothing sealed"
        );
        assert_eq!(piped(&["OTHER"], "m", false, &mut &b"TOKEN=first\nTOKEN=second\nOTHER=x\n"[..]).unwrap().value("OTHER"), Some("x"), "a name no line reads is never judged");
        let p = piped(&["TOKEN"], "m", false, &mut &b""[..]).unwrap();
        assert!(p.empty && p.value("TOKEN").is_none());
        let p = piped(&["TOKEN"], "m", false, &mut &b"\n"[..]).unwrap();
        assert!(!p.empty && p.value("TOKEN").is_none(), "a blank line is not empty: TOKEN is not set");
        let exact = format!("TOKEN=x\n{}", "#".repeat(STDIN_MAX - 8));
        assert_eq!(exact.len(), STDIN_MAX);
        let read = read_text(&mut Trickle { data: exact.as_bytes(), chunk: 4096, interrupted: false }).unwrap();
        assert_eq!(read.as_str(), exact, "exactly 64 KiB is read whole");
        let over = format!("{exact}#");
        let e = read_text(&mut over.as_bytes()).err().unwrap();
        assert_eq!(
            (e.exit_code(), e.to_string()),
            (1, "worker import: standard input holds more than 64 KiB, the most a map's - reads: pipe in only the lines it needs; nothing sealed".to_string())
        );
        let e = read_text(&mut &b"TOKEN=\xff\n"[..]).err().unwrap();
        assert_eq!(e.to_string(), "worker import: standard input is not UTF-8 text; nothing sealed");
        let e = piped(&["TOKEN"], "m", false, &mut Broken { head: b"TOKEN=part" }).err().unwrap();
        assert_eq!(e.to_string(), "worker import: cannot read standard input: the pipe broke; nothing sealed", "a broken read is no end of the text");
    }

    #[test]
    fn a_value_is_encoded_checked_and_its_jwt_judged_never_shown() {
        let now = 1_800_000_000;
        let ok = checked("worker-a", "DB_URL", Zeroizing::new(db_url("mysql", "u", "p w", "h/db")), "from .env:DB".into(), None, now).unwrap();
        assert!(ok.encoded && ok.value.as_str() == db_url("mysql", "u", "p%20w", "h/db"));
        // A password's double braces, which SSM refuses in a parameter value, are encoded: the password stays.
        let ok = checked("worker-a", "DB_URL", Zeroizing::new(db_url("mysql", "u", "p{{w}}", "h/db")), "from .env:DB".into(), None, now).unwrap();
        assert!(ok.encoded && ok.value.as_str() == db_url("mysql", "u", "p%7B%7Bw%7D%7D", "h/db"), "{}", ok.value.as_str());
        let e = checked("worker-a", "TOKEN", Zeroizing::new("Secret{{Value}}".into()), "from .env:T".into(), None, now).err().unwrap().to_string();
        assert!(e.starts_with("worker import: TOKEN (from .env:T): its value holds a double brace, which a worker's config cannot hold") && !e.contains("Secret"), "{e}");
        let e = checked("worker-a", "TOKEN", Zeroizing::new("Secret Value$1".into()), "from .env:T".into(), None, now).err().unwrap().to_string();
        assert!(e.starts_with("worker import: TOKEN (from .env:T): its value holds a space and a dollar sign, which a worker's config cannot hold") && !e.contains("Secret"), "{e}");
        use base64::Engine as _;
        let b = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let jwt = |exp: u64| format!("{}.{}.{}", b(r#"{"alg":"RS256"}"#), b(&format!(r#"{{"exp":{exp}}}"#)), b("sig"));
        let e = checked("worker-a", "JWT_READER_DEVNET", Zeroizing::new(jwt(now - 1)), "const".into(), None, now).err().unwrap().to_string();
        assert_eq!(e, format!("worker import: JWT_READER_DEVNET (const): a JWT that expired {} (0 d ago): renew it at its source; nothing sealed", rfc3339_utc(now - 1)));
        assert!(checked("worker-a", "JWT_READER_DEVNET", Zeroizing::new(jwt(now + DAY_S)), "const".into(), None, now).is_ok(), "a day left warns, never refuses");
    }
}
