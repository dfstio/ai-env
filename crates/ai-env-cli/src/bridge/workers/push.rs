//! `ai-env worker push <ID> [--check] [--if-changed] [--prev]` and `ai-env worker edit <ID>` (microvm61b).
//!
//! Push sends a worker's sealed config to its SecureString, `/ai-env/workers/<ID>/env`:
//! - as ai-env-ops: the key of `ai-env as ops|deployer`, else `credentials/ops.env` and its Touch ID
//!   (`RelayCtx::operator`, the account checked against the egress connector's); under `ai-env as root` or `ambient`
//!   it is refused before any unseal or AWS call (exit 9), as `relay tls` is: their aws child reads the user's own
//!   aws config, whose `cli_history` would record the value;
//! - one unseal of the container (or of `<ID>.env.prev` with `--prev`), its text read strictly and rendered
//!   canonical in zeroized memory (`canon`);
//! - `relay::params::put_secure`: the value on the aws child's stdin (`--value file:///dev/stdin`), never an argument
//!   or a file, a SecureString under `alias/aws/ssm`; created, and overwritten once SSM answers that it exists;
//! - then the audit row `worker_push` and `state/workers/<ID>.toml` (`state`): ids, numbers and the fingerprint.
//!
//! `--check` stops after the unseal, with the names, sizes and classes and no AWS call; `--if-changed` makes no
//! unseal and no AWS call when the container's SHA-256 is the one the last push recorded.
//!
//! `--prev` is a config rollback: it sends `<ID>.env.prev` and records the container it rolled back from, which
//! `--if-changed` (a deploy's push) and `import --push` then never send again until it changes ([`unchanged`]).
//! `.prev` is what ran before: an import or an edit makes the container it replaces `.prev` only when that one was the
//! last pushed ([`prev_for`]), so changes not pushed yet, or a container rolled back from, never take its place.
//!
//! Edit is `ai-env edit` on the container (one Touch ID) with a check of each save: a save that breaks the config's
//! rules (`canon`) is refused in the form, naming the variable and the rule, so no such result is ever kept. A
//! container the session changed keeps the one before as `<ID>.env.prev` (as [`prev_for`] says).
use super::canon::{self, class_of, describe, fp16, sha256_hex, valid_name, value_fault, Class, Config, ENV_MAX, JWT_WARN_DAYS, NAME_RULE, VALUE_RULE};
use super::state::{self, WorkerState};
use super::{checked_id, container_name, container_path, parameter_name, prev_path, read_sealed, unseal_bridge};
use crate::bridge::audit::event::WORKER_PUSH;
use crate::bridge::config::{BridgeConfig, Paths};
use crate::bridge::identity;
use crate::bridge::infra::write_atomic_mode;
use crate::bridge::registry::read_regular_file;
use crate::bridge::relay::cli::{audit, note, say, shell_word, RelayCtx};
use crate::bridge::relay::params::{put_secure, tls_refused};
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::redact::{forget_secret, register_secret, scrub};
use crate::wire::time::{rfc3339_utc, unix_now};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const DAY_S: u64 = 86_400;

/// `ai-env worker push`'s arguments.
pub struct PushArgs<'a> {
    pub id: &'a str,
    pub check: bool,
    pub if_changed: bool,
    pub prev: bool,
}

/// `worker push <id> [--if-changed] [--prev]` as given: what a refusal names after `ai-env`.
pub(crate) fn given(id: &str, if_changed: bool, prev: bool) -> Vec<String> {
    let mut out = vec!["worker".to_string(), "push".to_string(), id.to_string()];
    out.extend(if_changed.then(|| "--if-changed".to_string()));
    out.extend(prev.then(|| "--prev".to_string()));
    out
}

/// A push past its refusals: the marker passed the gate, `bridge.toml` and `state/infra.toml` read. No AWS call and
/// no Touch ID yet.
pub(crate) struct Ready {
    ctx: RelayCtx,
}

/// The refusals of a push before any unseal or AWS call: `ai-env as root` and `ambient` (exit 9, `params::tls_refused`'s
/// rule, naming the command to run instead, as `given`), then `RelayCtx::load` (exit 1 naming
/// `make infra-status WRITE=1`). An ops or deployer marker passes, and so does none: the operator is then
/// `credentials/ops.env`; a marker the resolver refuses keeps its own refusal at `RelayCtx::operator`.
pub(crate) fn ready(given: &[String]) -> Result<Ready> {
    if tls_refused(identity::declared().as_ref()) {
        let shown: Vec<String> = given.iter().map(|a| shell_word(a)).collect();
        return Err(CliError::Policy(format!(
            "worker push: under ai-env as root or ambient the aws CLI reads your own aws config, whose cli_history would record the worker's config: run ai-env as ops -- ai-env {} (or with no ai-env as: credentials/ops.env)",
            shown.join(" ")
        )));
    }
    Ok(Ready { ctx: RelayCtx::load()? })
}

/// The container a push reads (`--prev`: the one before) and its name in messages.
fn source(paths: &Paths, id: &str, prev: bool) -> (std::path::PathBuf, String) {
    if prev {
        (prev_path(paths, id), format!("{}.prev", container_name(id)))
    } else {
        (container_path(paths, id), container_name(id))
    }
}

/// What makes a missing container, for the refusals that name it.
fn makes(id: &str, prev: bool) -> String {
    if prev {
        format!("an import with --update or an edit of {id} keeps the one before")
    } else {
        format!("ai-env worker import {id} --map FILE makes it")
    }
}

/// `ai-env worker push` (see the module doc).
pub fn cmd_push(store: &Keystore, args: &PushArgs) -> Result<()> {
    let id = checked_id(args.id)?;
    let paths = Paths::resolve()?;
    let (path, shown) = source(&paths, id, args.prev);
    let what = format!("worker push: {shown}");
    if args.check {
        let sealed = read_sealed(&path, &shown, &makes(id, args.prev))?;
        let plain = unseal_bridge(store, &paths, &sealed, &shown)?;
        let config = canon::parse_strict(&plain).map_err(|e| CliError::Msg(format!("{what}: {e}: fix it with ai-env worker edit {id}")))?;
        drop(plain);
        return report_check(id, &config, unix_now());
    }
    let ready = ready(&given(id, args.if_changed, args.prev))?;
    let sealed = read_sealed(&path, &shown, &makes(id, args.prev))?;
    let sha = sha256_hex(sealed.text.as_bytes());
    if args.if_changed && unchanged(&paths, id, &sha) {
        return Ok(());
    }
    // --prev: the container it rolls back from, which `--if-changed` then never sends again until it changes.
    let rolled_back_sha256 = if args.prev { read_regular_file(&container_path(&paths, id)).ok().flatten().map(|t| sha256_hex(t.as_bytes())) } else { None };
    let plain = unseal_bridge(store, &paths, &sealed, &shown)?;
    let config = canon::parse_strict(&plain).map_err(|e| CliError::Msg(format!("{what}: {e}: fix it with ai-env worker edit {id}; nothing pushed")))?;
    drop(plain);
    let now = unix_now();
    jwt_gate(&config, now).map_err(|e| CliError::Msg(format!("{what}: {e}; nothing pushed")))?;
    let text = config.render();
    push_text(&ready, &paths, id, &config, &text, &Pushed { container_sha256: &sha, from_prev: args.prev, rolled_back_sha256 })
}

/// The sealed file a push sends: its SHA-256 (what `--if-changed` compares), whether it is `<id>.env.prev` (`--prev`,
/// a rollback), and then the SHA-256 of the container it rolls back from (none without a container).
pub(crate) struct Pushed<'a> {
    pub(crate) container_sha256: &'a str,
    pub(crate) from_prev: bool,
    pub(crate) rolled_back_sha256: Option<String>,
}

/// Whether the last push recorded `sha`, the container's SHA-256 (`--if-changed`): then it says so, `unchanged since
/// v<N>: …`. So does the container a `--prev` push rolled back from, until it changes: a deploy's `push --if-changed`
/// never undoes a rollback. A record that cannot be read is a warning, and no record at all, as a changed container,
/// is `false`.
pub(crate) fn unchanged(paths: &Paths, id: &str, sha: &str) -> bool {
    match state::read(paths, id) {
        Ok(Some(last)) if last.container_sha256 == sha => {
            say(&format!("unchanged since v{}: {} fp {} ({} names), not pushed", last.version, last.parameter, last.fp16, last.names.len()));
            true
        }
        Ok(Some(last)) if last.rolled_back_sha256.as_deref() == Some(sha) => {
            let shown = container_name(id);
            say(&format!(
                "unchanged since v{}: {} fp {} ({} names), not pushed: v{} rolled back to {shown}.prev, and {shown} is still the config it rolled back from (fix it, then ai-env worker push {id})",
                last.version,
                last.parameter,
                last.fp16,
                last.names.len(),
                last.version
            ));
            true
        }
        Ok(_) => false,
        Err(e) => {
            note(&format!("warning: {e}: pushing"));
            false
        }
    }
}

/// What an import or an edit does with `<id>.env.prev` when it replaces the container whose file text is `old`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Prev {
    /// `old` becomes `.prev`: it is the config last pushed from this Mac, nothing was pushed yet, or there is no `.prev`.
    Replace,
    /// `.prev` stays: `old` never reached the parameter as the last push (a change not pushed yet, or the config a
    /// `--prev` push rolled back from), so `.prev` still holds what ran before it, `push --prev`'s rollback.
    Keep { version: u64 },
}

/// [`Prev`] for `id`'s container `old` (its file's text), from the record of the last push (an unreadable one is a
/// warning, and `Replace`).
pub(crate) fn prev_for(paths: &Paths, id: &str, old: &str) -> Prev {
    if !prev_path(paths, id).exists() {
        return Prev::Replace;
    }
    match state::read(paths, id) {
        Ok(Some(last)) if last.container_sha256 != sha256_hex(old.as_bytes()) => Prev::Keep { version: last.version },
        Ok(_) => Prev::Replace,
        Err(e) => {
            note(&format!("warning: {e}: the replaced container becomes .prev"));
            Prev::Replace
        }
    }
}

/// The JWTs of `config` at `now`: `Err` naming the first one expired; a warning for each within
/// [`JWT_WARN_DAYS`].
fn jwt_gate(config: &Config, now: u64) -> std::result::Result<(), String> {
    for (name, value) in config.iter() {
        if let Class::Jwt { exp: Some(exp) } = class_of(value) {
            if exp <= now {
                return Err(format!("{name} is a JWT that expired {} ({} d ago): import the renewed one", rfc3339_utc(exp), (now - exp) / DAY_S));
            }
            if exp - now < JWT_WARN_DAYS * DAY_S {
                note(&format!("warning: {name}: the JWT expires {} (in {} h): renew it soon", rfc3339_utc(exp), (exp - now) / 3600));
            }
        }
    }
    Ok(())
}

/// `--check`: each name with its size and class, then the whole; an expired JWT is exit 1.
fn report_check(id: &str, config: &Config, now: u64) -> Result<()> {
    for (name, value) in config.iter() {
        say(&format!("ok {name} ({} bytes), {}", value.len(), describe(&class_of(value), now)));
    }
    let text = config.render();
    say(&format!("{} would hold {} names, {} of {ENV_MAX} bytes, fp {}: no AWS call (--check)", parameter_name(id), config.len(), text.len(), fp16(&text)));
    jwt_gate(config, now).map_err(|e| CliError::Msg(format!("worker push --check: {e}")))
}

/// Push `text`, `config`'s canonical text, as the operator `ready` resolves (ops' Touch ID without a runner): created,
/// else overwritten; then the audit row, the state file and the `pushed …` line. `source` is the sealed file it came
/// from ([`Pushed`]).
pub(crate) fn push_text(ready: &Ready, paths: &Paths, id: &str, config: &Config, text: &str, source: &Pushed) -> Result<()> {
    let from_prev = source.from_prev;
    let op = ready.ctx.operator("worker push")?;
    let name = parameter_name(id);
    // A value an aws answer would echo is masked in what the error shows.
    let values: Vec<&str> = config.iter().map(|(_, v)| v).collect();
    for v in &values {
        register_secret(v);
    }
    let put = put_secure(&op, &name, text, false).or_else(|e| if e.contains("ParameterAlreadyExists") { put_secure(&op, &name, text, true) } else { Err(e) });
    let put = put.map_err(|e| CliError::Aws(format!("worker push: {name}: {}", scrub(&e))));
    for v in &values {
        forget_secret(v);
    }
    let version = put?;
    let fp = fp16(text);
    let mut row = vec![("worker_id", id.to_string()), ("version", version.to_string()), ("fp16", fp.clone()), ("names", config.len().to_string())];
    if from_prev {
        row.push(("from", "prev".to_string()));
    }
    audit(paths, WORKER_PUSH, &row);
    let now = unix_now();
    let jwt_exp = config.iter().filter_map(|(n, v)| match class_of(v) {
        Class::Jwt { exp: Some(exp) } => Some((n.to_string(), rfc3339_utc(exp))),
        _ => None,
    });
    let record = WorkerState {
        worker_id: id.to_string(),
        parameter: name.clone(),
        version,
        fp16: fp.clone(),
        container_sha256: source.container_sha256.to_string(),
        names: config.names(),
        pushed_at: rfc3339_utc(now),
        from: from_prev.then(|| "prev".to_string()),
        rolled_back_sha256: source.rolled_back_sha256.clone().filter(|_| from_prev),
        jwt_exp: jwt_exp.collect(),
    };
    if let Err(e) = state::write(paths, &record) {
        note(&format!("warning: {} not written: {e} (the next --if-changed pushes again)", state::state_name(id)));
    }
    say(&format!("pushed {name} v{version} fp {fp} ({} names)", config.len()));
    Ok(())
}

// ---- edit ---------------------------------------------------------------------------------

/// `ai-env worker edit <ID>` (see the module doc).
pub fn cmd_edit(store: &Keystore, id: &str, insecure_terminal: bool) -> Result<()> {
    let id = checked_id(id)?;
    let paths = Paths::resolve()?;
    let path = container_path(&paths, id);
    let shown = container_name(id);
    let before = read_sealed(&path, &shown, &makes(id, false))?;
    let cfg = BridgeConfig::load(&paths)?.unwrap_or_default();
    let age = crate::age_cmd::AgeTool::probe()?;
    let opts = crate::edit::EditOpts { file: path.clone(), key: Some(cfg.creds.key.clone()), identity: None, insecure_terminal };
    let edited = crate::edit::hook::with_check(save_check, || crate::edit::run_edit(store, &age, &opts));
    // A session that saved keeps the container it started from as `.prev` when that one was the last pushed ([`Prev`]; a
    // no-op session leaves `.prev` alone).
    if read_regular_file(&path).ok().flatten().is_some_and(|after| after != before.text) {
        match prev_for(&paths, id, &before.text) {
            Prev::Replace => match write_atomic_mode(&prev_path(&paths, id), before.text.as_bytes(), 0o600) {
                Ok(()) => say(&format!("{shown} saved; the one before is kept as {shown}.prev (ai-env worker push {id} sends the new one, --prev the one before)")),
                Err(e) => note(&format!("warning: {shown}.prev not written: {e}")),
            },
            Prev::Keep { version } => say(&format!("{shown} saved; {shown}.prev kept as it was: the one before the session was not the config last pushed (v{version})")),
        }
    }
    edited
}

/// `worker edit`'s check of each save (`edit::hook::SaveCheck`): what `canon::Config::check` asks of a pushed config,
/// one value in the clear at a time (only the names and the size are kept between them).
fn save_check(entries: &mut dyn crate::edit::hook::Entries) -> std::result::Result<(), String> {
    let mut names = BTreeSet::new();
    let mut size = 0usize;
    entries.each(&mut |name: &str, raw: &[u8]| {
        if !valid_name(name) {
            return Err(format!("{name} is not a worker variable name ({NAME_RULE})"));
        }
        if !names.insert(name.to_string()) {
            return Err(format!("{name} is set twice: set it once"));
        }
        let value = decoded(name, raw)?;
        if let Some(fault) = value_fault(&value) {
            return Err(format!("the value of {name} {fault} (a value is {VALUE_RULE})"));
        }
        size += name.len() + value.len() + 2;
        Ok(())
    })?;
    if names.is_empty() {
        return Err("it sets no variable".to_string());
    }
    if size > ENV_MAX {
        return Err(format!("its canonical text would be {size} bytes, over the {ENV_MAX} of an SSM Standard parameter: shorten or drop a value"));
    }
    Ok(())
}

/// A form's raw value (the text after `=`, quotes included) as the strict parser reads it, built in one buffer of
/// its size.
fn decoded(name: &str, raw: &[u8]) -> std::result::Result<Zeroizing<String>, String> {
    let raw = std::str::from_utf8(raw).map_err(|_| format!("the value of {name} is not UTF-8"))?;
    let mut line = Zeroizing::new(String::with_capacity(name.len() + 1 + raw.len()));
    line.push_str(name);
    line.push('=');
    line.push_str(raw);
    canon::Assignment { line: 1, name, text: &line }.value().map_err(|_| format!("the value of {name} is not one dotenv value (an unterminated or broken quote)"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::temp_values::{echoes, random_words};

    /// A form's entries, as `edit` walks them: each value handed over alone.
    struct Form<'a>(Vec<(&'a str, &'a str)>);

    impl crate::edit::hook::Entries for Form<'_> {
        fn each(&mut self, f: &mut crate::edit::hook::Visit<'_>) -> std::result::Result<(), String> {
            self.0.iter().try_for_each(|(n, v)| f(n, v.as_bytes()))
        }
    }

    /// The edit check refuses each rule a pushed config keeps, naming the variable and the rule, never the value.
    #[test]
    fn a_save_that_breaks_the_rules_is_refused_naming_the_variable_and_the_rule() {
        assert_eq!(save_check(&mut Form(vec![("A", "'quoted ok'")])).unwrap_err(), format!("the value of A holds a space (a value is {VALUE_RULE})"));
        assert_eq!(save_check(&mut Form(vec![("A", "1"), ("B", "x"), ("A", "2")])).unwrap_err(), "A is set twice: set it once");
        assert_eq!(save_check(&mut Form(vec![("lower", "1")])).unwrap_err(), format!("lower is not a worker variable name ({NAME_RULE})"));
        assert_eq!(save_check(&mut Form(vec![("A", "\"\"")])).unwrap_err(), format!("the value of A is empty (a value is {VALUE_RULE})"));
        assert_eq!(save_check(&mut Form(vec![])).unwrap_err(), "it sets no variable");
        let big: &'static str = Box::leak("x".repeat(ENV_MAX).into_boxed_str());
        assert_eq!(save_check(&mut Form(vec![("A", big)])).unwrap_err(), format!("its canonical text would be {} bytes, over the {ENV_MAX} of an SSM Standard parameter: shorten or drop a value", ENV_MAX + 3));
        assert_eq!(save_check(&mut Form(vec![("A", "'single'"), ("B", "\"double\""), ("C", "plain")])), Ok(()));
        let [a, b] = random_words();
        let e = save_check(&mut Form(vec![("TOKEN", &format!("{a}${b}"))])).unwrap_err();
        assert!(e.contains("a dollar sign") && !echoes(&e, &a) && !echoes(&e, &b), "{e}");
        // SSM refuses a parameter value holding `{{` or `}}`: so does the form, before the save.
        assert_eq!(save_check(&mut Form(vec![("A", "x{{y}}")])).unwrap_err(), format!("the value of A holds a double brace (a value is {VALUE_RULE})"));
    }

    #[test]
    fn a_refused_push_names_the_command_to_run_as_given() {
        assert_eq!(given("worker-a", true, true), ["worker", "push", "worker-a", "--if-changed", "--prev"]);
        assert_eq!(given("worker-a", false, false), ["worker", "push", "worker-a"]);
    }
}
