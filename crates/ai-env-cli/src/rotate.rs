//! `ai-env keys rotate NAME`: a classic key replaced by a post-quantum pair of
//! the same name, so whatever names the key (`.ai-env.toml`, the bridge's
//! `[creds].key`, the default key) stays true. No step leaves a file that no
//! key opens, and each stop is recognised by what is on disk, so that the same
//! command goes on from there:
//!
//! ```text
//! Fresh  keys/NAME                    the classic key. keys/.rotating, if it is there, is a
//!                                     pair that was never finished: no file is sealed to it,
//!                                     and the next run deletes it
//! Files  keys/NAME                    the classic key; files not reached yet are sealed to it
//!        keys/NAME-next               the new pair, whole and proven, with rotation.toml:
//!                                     whose rotation this is and the folders it was given
//! Names  keys/NAME-classic            the classic key, with replaced.toml: the same record
//!        keys/NAME-next               as above; no keys/NAME: a stop between the two renames
//! Proof  keys/NAME-classic            as above
//!        keys/NAME                    the new pair, still with rotation.toml: Touch ID has not
//!                                     opened a file with it yet
//! Done   keys/NAME-classic            as above, until `keys forget`
//!        keys/NAME                    the new pair, no rotation.toml
//! ```
//!
//! One rename makes each step: `.rotating`'s pair to `NAME-next` (Files), `NAME`
//! to `NAME-classic` (Names), `NAME-next` to `NAME` (Proof). A file is replaced
//! by one rename too, once the new recovery identity has opened its successor
//! to the same bytes; what a kill leaves of a write (`.FILE.rotate.tmp`) is no
//! file's only copy, and the next run writes over it. In every state a file is
//! sealed to one of the two keys, and `ai-env show` finds which by the file's
//! tags, not by a name. The new recovery identity opens no file that was not
//! re-encrypted, so every error and the report say to keep the old one.
use crate::age_cmd::{macos_fault, AgeTool};
use crate::bail;
use crate::ceremony::{
    create_se_identity, entry_name, new_key_plugin, prove_key, read_secret_from_tty,
    run_recovery_ceremony, today_string, trim_in_place, tty_print, ACCESS_CONTROLS,
};
use crate::commands::{containers_under, load_container, unseen_line, Place};
use crate::config;
use crate::container;
use crate::errors::{CliError, Result};
use crate::outln;
use crate::select::keys_of_file;
use crate::store::{
    lacks_own, shown, validate_key_name, write_atomic, KeyKind, KeyMeta, Keystore,
};
use ai_env_age::{decode_recipient, Recipient};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// In the new pair's folder until Touch ID has opened a file with it.
const UNFINISHED: &str = "rotation.toml";
/// In the old key's folder from the first rename on.
const REPLACED: &str = "replaced.toml";
/// The keystore, inside `keys/` and named like no key, where the pair is made.
const STAGING: &str = ".rotating";
/// Why one of the bridge's credentials stayed that could have gone over.
const WAITED: &str = "the bridge's credentials go over together, and another one failed";
/// How the name of a file ends that [`write_over`] has not renamed yet.
const UNWRITTEN: &str = ".rotate.tmp";

/// Which key a rotation replaces, and every folder it was given so far.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    key: String,
    dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Fresh,
    Files,
    Names,
    Proof,
    Done,
}

pub struct RotateOpts {
    pub name: String,
    pub dirs: Vec<PathBuf>,
    pub recipient_files: Vec<PathBuf>,
    pub label: Option<String>,
}

fn next(name: &str) -> String {
    format!("{name}-next")
}

fn classic(name: &str) -> String {
    format!("{name}-classic")
}

fn record(store: &Keystore, folder: &str, file: &str) -> Option<Record> {
    toml::from_str(&fs::read_to_string(store.key_dir(folder).join(file)).ok()?).ok()
}

fn save_record(store: &Keystore, folder: &str, file: &str, record: &Record) -> Result<()> {
    let text = toml::to_string_pretty(record)
        .map_err(|e| CliError::Msg(format!("cannot write {file}: {e}")))?;
    write_over(&store.key_dir(folder).join(file), text.as_bytes(), 0o600)
}

/// Why nothing may go on with a rotation: a record in the key folder `folder`
/// is there and does not tell which folders it was given, or names a key whose
/// rotation has no such folder. Every reader of a record takes one that does not
/// fit its folder for none.
fn damaged(store: &Keystore, folder: &str) -> Option<String> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let there = |folder: &str| store.key_dir(folder).exists();
    [(UNFINISHED, "-next"), (REPLACED, "-classic")].iter().find_map(|(file, end)| {
        let path = store.key_dir(folder).join(file);
        let text = match fs::read_to_string(&path) {
            Err(e) if matches!(e.kind(), NotFound | NotADirectory) => return None,
            text => text.map_err(|e| e.to_string()),
        };
        let record = text.and_then(|text| {
            toml::from_str::<Record>(&text).map_err(|e| e.message().replace('\n', ", "))
        });
        let first = folder.strip_suffix(end);
        // A rotation of `folder` itself, whose name may end like that, has this
        // folder beside it.
        let second = if *file == UNFINISHED { classic(folder) } else { next(folder) };
        let fits = |key: &str| match first {
            Some(first) => key == first || (key == folder && there(&second)),
            // An old key that was given another name is a key like any other.
            None => key == folder || *file == REPLACED,
        };
        // What a mended record names, where the folders tell. Without one that
        // does, `folder` may be the name a user gave the key: a record of that
        // name would say that no file needs it.
        let beside = |key: &str| {
            [key.to_string(), next(key), classic(key)].iter().any(|f| f != folder && there(f))
        };
        let key = first.filter(|key| beside(key)).or_else(|| there(&second).then_some(folder));
        let or_mend = |otherwise: &str| match key {
            Some(key) => format!("; if only the record is wrong, mend it: key = {key:?}"),
            None => otherwise.to_string(),
        };
        let path = path.display();
        Some(match record {
            Ok(record) if fits(&record.key) => return None,
            Ok(Record { key: named, .. }) if named == folder => format!(
                "{path} names key {named:?} itself, and the other key of that rotation, {second:?}, \
                 is not here. If its folder was renamed, give it back its name{}",
                or_mend("; if it is gone for good, delete this record")
            ),
            Ok(Record { key: named, .. }) => format!(
                "{path} names key {named:?}, whose rotation has it in the folder {named}{end}. If \
                 this folder was renamed, give it back that name{}",
                or_mend("")
            ),
            Err(why) => format!(
                "{path} cannot be read ({why}). It names the key of a rotation and the folders that \
                 may hold its files: key = {} and dirs = [\"/one/folder\", \"/another\"]. Mend it",
                key.map_or("\"NAME\" (the one that was to be replaced)".into(), |key| format!("{key:?}"))
            ),
        })
    })
}

/// Stops at a [`damaged`] record of a rotation that `name` may belong to: without
/// it, a key that files still need would look like any other.
pub fn check_records(store: &Keystore, name: &str) -> Result<()> {
    let first = name.strip_suffix("-next").or_else(|| name.strip_suffix("-classic"));
    for key in std::iter::once(name).chain(first) {
        for folder in [key.to_string(), next(key), classic(key)] {
            if let Some(why) = damaged(store, &folder) {
                bail!("{why}, then run this again — nothing was changed");
            }
        }
    }
    Ok(())
}

/// `data` in place of `path` by one rename. Whoever writes here holds the lock,
/// so a file with the name of the unfinished one is a killed run's.
fn write_over(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let cannot = |why: &dyn std::fmt::Display| {
        CliError::Msg(format!("cannot write {}: {why}", path.display()))
    };
    let name = path.file_name().and_then(|n| n.to_str());
    let name = name.ok_or_else(|| cannot(&"its name is not UTF-8"))?;
    let unfinished = path.with_file_name(format!(".{name}{UNWRITTEN}"));
    let _ = fs::remove_file(&unfinished);
    let written = (|| -> std::io::Result<()> {
        let mut new = fs::OpenOptions::new();
        let mut file = new.write(true).create_new(true).mode(0o600).open(&unfinished)?;
        file.write_all(data)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        fs::rename(&unfinished, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&unfinished);
    }
    sync_folder(path.parent());
    written.map_err(|e| cannot(&e))
}

/// Makes the renames in `dir` last.
fn sync_folder(dir: Option<&Path>) {
    if let Some(dir) = dir.and_then(|d| fs::File::open(d).ok()) {
        let _ = dir.sync_all();
    }
}

/// The rotation whose new pair `folder` holds under its first name.
fn pair_of(store: &Keystore, folder: &str) -> Option<Record> {
    record(store, folder, UNFINISHED).filter(|r| folder == next(&r.key))
}

/// The rotation of `name` whose new pair has the name and not its Touch ID.
fn unproven(store: &Keystore, name: &str) -> Option<Record> {
    record(store, name, UNFINISHED).filter(|r| name == r.key)
}

/// The rotation whose old key `folder` holds.
fn replaced(store: &Keystore, folder: &str) -> Option<Record> {
    record(store, folder, REPLACED).filter(|r| folder == classic(&r.key))
}

/// The key here that `name` replaces: whose files are `name`'s to take over.
/// For the new pair of an unfinished rotation it is the key of that one.
pub fn predecessor(store: &Keystore, name: &str) -> Option<String> {
    let key = pair_of(store, name).map_or_else(|| name.to_string(), |r| r.key);
    if key != name && store.key_exists(&key) {
        return Some(key);
    }
    let old = classic(&key);
    replaced(store, &old).map(|_| old).filter(|old| store.key_exists(old))
}

/// The key whose post-quantum pair replaced the key `name`.
pub fn replaced_by(store: &Keystore, name: &str) -> Option<String> {
    replaced(store, name).map(|r| r.key)
}

fn stage(store: &Keystore, name: &str) -> Result<Stage> {
    let (new, old) = (next(name), classic(name));
    let taken = |key: &str| store.key_dir(key).symlink_metadata().is_ok();
    let in_the_way = |key: &str| {
        CliError::Msg(format!(
            "a rotation of {name:?} needs the name {key:?}, and a key that is not from one has it. \
             Give that key another name by renaming its folder, {} (its files keep opening), then \
             run this again — nothing was changed",
            store.key_dir(key).display()
        ))
    };
    let begun = pair_of(store, &new).is_some();
    if taken(&new) && !begun {
        return Err(in_the_way(&new));
    }
    if taken(&old) && replaced(store, &old).is_none() {
        return Err(in_the_way(&old));
    }
    match (store.key_exists(name), begun, taken(&old)) {
        (true, true, false) => Ok(Stage::Files),
        (false, true, true) => Ok(Stage::Names),
        (true, false, _) if unproven(store, name).is_some() => Ok(Stage::Proof),
        (true, false, false) => Ok(Stage::Fresh),
        (true, false, true) if store.kind_of(name) == Some(KeyKind::PostQuantum) => Ok(Stage::Done),
        (true, _, true) => Err(in_the_way(&old)),
        (false, true, false) => bail!(
            "key {name:?} is gone, and {new:?} is the new pair of its unfinished rotation: its \
             files open as they are. To give it the name, rename the folder {} to {name}, then run \
             this again",
            store.key_dir(&new).display()
        ),
        (false, false, _) => Err(no_key(store, name)),
    }
}

/// `name` is not here. After a rotation it can be made again.
fn no_key(store: &Keystore, name: &str) -> CliError {
    CliError::NoKey(match replaced(store, &classic(name)) {
        Some(_) => format!(
            "key {name:?} is not here any more, only the key it replaced, {:?}. {}",
            classic(name),
            make_again(name)
        ),
        None => format!("key {name:?} does not exist (ai-env keys list)"),
    })
}

fn make_again(name: &str) -> String {
    format!("Make key {name:?} again first, with its NEW recovery identity: ai-env keys restore {name}")
}

/// One rotation (or `rekey --to`, or a `keys forget` that depends on one) at a
/// time: the lock ends with the process.
fn lock(store: &Keystore) -> Result<fs::File> {
    let keys = store.root().join("keys");
    let held = fs::File::open(&keys)
        .map_err(|e| CliError::NoKey(format!("no keys in {}: {e}", keys.display())))?;
    match held.try_lock() {
        Ok(()) => Ok(held),
        Err(fs::TryLockError::WouldBlock) => bail!(
            "another ai-env is changing keys or files of a rotation — wait for it to end, then run \
             this again"
        ),
        Err(fs::TryLockError::Error(e)) => bail!("cannot lock {}: {e}", keys.display()),
    }
}

/// A line of the report. Once files have been replaced a closed terminal or
/// pipe ends nothing: the work goes on and the next run says it again.
fn say(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

fn warn(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// The command that goes on with a rotation, for the shell.
fn again(name: &str, dirs: &[PathBuf]) -> String {
    let mut command = format!("ai-env keys rotate {name}");
    for dir in dirs {
        command.push_str(" --rekey ");
        command.push_str(&for_shell(dir));
    }
    if dirs.is_empty() {
        command.push_str(" --rekey DIR");
    }
    command
}

fn for_shell(path: &Path) -> String {
    let text = path.display().to_string();
    if text.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+@".contains(c)) {
        text
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

pub fn rotate(store: &Keystore, age: &AgeTool, opts: &RotateOpts) -> Result<()> {
    rotation(store, age, opts).map_err(|e| {
        let name = opts.name.as_str();
        if [pair_of(store, &next(name)), unproven(store, name), replaced(store, &classic(name))]
            .iter()
            .any(Option::is_some)
        {
            warn(&keep_old(store, name));
        }
        // Exit 0 for a closed pipe would say that the rotation is done.
        match e {
            CliError::BrokenPipe => CliError::Msg(
                "the output was closed before the rotation was done — run the same command again"
                    .into(),
            ),
            other => other,
        }
    })
}

fn strongbox(store: &Keystore, key: &str) -> String {
    let entry = store.load_meta(key).and_then(|m| m.strongbox_entry);
    entry.map(|e| format!(" (Strongbox: {e})")).unwrap_or_default()
}

/// What nobody may miss while a file can still be sealed to the old key.
fn keep_old(store: &Keystore, name: &str) -> String {
    let old = classic(name);
    let folder = if store.key_exists(&old) { &old } else { name };
    format!(
        "KEEP the OLD recovery identity of {name:?}{}: the new one does not open a file that was not \
         re-encrypted, only the old one does",
        strongbox(store, folder)
    )
}

/// What opens files that `name` had before its present pair, once no key here
/// does.
fn with_old_identity(store: &Keystore, name: &str) -> Option<String> {
    store.load_meta(name)?.replaced_recovery?;
    Some(format!(
        "A file sealed to {name:?} before it got this pair opens with its OLD recovery identity, one \
         sealed to an earlier enclave key of this pair with the one it has now: ai-env keys restore \
         {name} --rekey DIR takes either"
    ))
}

/// Keys whose recipients.txt is missing: nothing is sealed with them, and they
/// do not stand in the way of the others' files.
fn name_half_made(store: &Keystore) {
    for (key, _) in store.keys() {
        let recipients = store.recipients_path(&key);
        if let Some(why) = lacks_own(&recipients).filter(|_| !recipients.is_file()) {
            warn(&why);
        }
    }
}

fn rotation(store: &Keystore, age: &AgeTool, opts: &RotateOpts) -> Result<()> {
    let name = opts.name.as_str();
    validate_key_name(name)?;
    if let Some(r) = pair_of(store, name) {
        bail!(
            "{name:?} is the new pair of an unfinished rotation — go on with it: {}",
            again(&r.key, &r.dirs)
        );
    }
    if let Some(r) = replaced(store, name) {
        bail!(
            "{name:?} is the old key of {0:?}, which a post-quantum pair has replaced. Take files \
             over with: {1}",
            r.key,
            again(&r.key, &r.dirs)
        );
    }
    let extras = extra_recipients(&opts.recipient_files)?;
    if opts.label.as_deref().is_some_and(|l| l.chars().any(char::is_control)) {
        return Err(CliError::Usage(
            "--label must be a single line without control characters".into(),
        ));
    }
    let mut dirs = Vec::new();
    for dir in &opts.dirs {
        dirs.push(folder(dir)?);
    }
    let _lock = lock(store)?;
    check_records(store, name)?;
    name_half_made(store);
    let stage = stage(store, name)?;
    let staging = store.key_dir(STAGING);
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    let (new, old) = (next(name), classic(name));
    // The folders earlier runs were given count too.
    let known = match stage {
        Stage::Fresh => None,
        Stage::Files => pair_of(store, &new),
        Stage::Names | Stage::Proof | Stage::Done => {
            replaced(store, &old).or_else(|| unproven(store, name))
        }
    };
    let mut record = known.unwrap_or(Record { key: name.to_string(), dirs: Vec::new() });
    let before = record.dirs.len();
    for dir in dirs {
        if !record.dirs.contains(&dir) {
            record.dirs.push(dir);
        }
    }
    let grown = record.dirs.len() > before;
    let mut work = Work { done: Vec::new(), failed: Vec::new() };
    match stage {
        Stage::Fresh => match store.kind_of(name) {
            Some(KeyKind::PostQuantum) => {
                outln!("key {name:?} is post-quantum already — nothing to rotate");
                if let Some(way) = with_old_identity(store, name) {
                    outln!("{way}");
                }
                return Ok(());
            }
            Some(KeyKind::Classic) => {
                begin(store, age, name, &extras, opts.label.as_deref(), &record, &mut work)?;
            }
            None => bail!(
                "nothing in {} tells what kind of key {name:?} is — keystore is damaged",
                store.key_dir(name).display()
            ),
        },
        Stage::Files => {
            missing_extras(store, &new, name, &extras)?;
            if grown {
                save_record(store, &new, UNFINISHED, &record)?;
            }
            outln!(
                "the rotation of {name:?} is not finished: its new pair is made, and files are \
                 still to be re-encrypted"
            );
            go_on(store, age, name, name, &new, &record, &mut work)?;
        }
        Stage::Names | Stage::Proof => {
            let pair = if stage == Stage::Names { &new } else { &opts.name };
            missing_extras(store, pair, name, &extras)?;
            if grown && store.key_exists(&old) {
                save_record(store, &old, REPLACED, &record)?;
            }
            outln!("the rotation of {name:?} is not finished: going on with its last steps");
        }
        Stage::Done => {
            missing_extras(store, name, name, &extras)?;
            if grown {
                save_record(store, &old, REPLACED, &record)?;
            }
            outln!("key {name:?} has its post-quantum pair; its old key is {old:?}");
            go_on(store, age, name, &old, name, &record, &mut work)?;
        }
    }
    if matches!(stage, Stage::Fresh | Stage::Files) {
        credentials_moved(store, name, &record, &work)?;
    }
    if matches!(stage, Stage::Fresh | Stage::Files | Stage::Names) {
        swap_names(store, name, &record)?;
    }
    if stage != Stage::Done {
        prove_enclave_key(store, age, name, &record, &work)?;
        say(&format!("key {name:?} is post-quantum now; its old key is kept as {old:?}"));
    }
    report(store, name, &record, &work);
    if !work.failed.is_empty() {
        bail!(
            "{} file(s) named above could not be re-encrypted and stay sealed to the old key, \
             {old:?} — fix the cause, then run the same command again",
            work.failed.len()
        );
    }
    Ok(())
}

/// What a run did with the files it took on.
struct Work {
    done: Vec<PathBuf>,
    failed: Vec<(PathBuf, String)>,
}

/// A folder the user named, as the record keeps it.
fn folder(dir: &Path) -> Result<PathBuf> {
    let unusable = |why: String| {
        CliError::Msg(format!("{}: not a readable directory ({why})", dir.display()))
    };
    let real = dir.canonicalize().map_err(|e| unusable(e.to_string()))?;
    fs::read_dir(&real).map_err(|e| unusable(e.to_string()))?;
    if real.to_str().is_none() {
        return Err(unusable("its path is not UTF-8, so it cannot be recorded".into()));
    }
    Ok(real)
}

/// The recipients in the `--recipient-file` files, one a line as age reads
/// them. No message quotes a line: a mispasted private identity may be in it.
fn extra_recipients(files: &[PathBuf]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for path in files {
        let text = fs::read_to_string(path)
            .map(Zeroizing::new)
            .map_err(|e| CliError::Msg(format!("cannot read {}: {e}", path.display())))?;
        if Zeroizing::new(text.to_ascii_uppercase()).contains("AGE-SECRET-KEY") {
            bail!(
                "{} holds a PRIVATE identity — a recipient is the public `age1pq1…` half (get it \
                 with: age-keygen -y). Never store or share the private part; if it was ever \
                 exposed, rotate it",
                path.display()
            );
        }
        let before = out.len();
        let mut repeated = false;
        for (n, line) in text.lines().map(str::trim).enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let recipient = line.to_ascii_lowercase();
            if !matches!(decode_recipient(&recipient), Ok(Recipient::Pq(_) | Recipient::TagPq(_))) {
                bail!(
                    "{}, line {}: not a post-quantum recipient (age1pq1… or age1tagpq1…), and age \
                     seals no file to a post-quantum key and a classic recipient together",
                    path.display(),
                    n + 1
                );
            }
            if out.contains(&recipient) {
                repeated = true;
            } else {
                out.push(recipient);
            }
        }
        if out.len() == before && !repeated {
            bail!("{} names no recipient", path.display());
        }
    }
    Ok(out)
}

/// `--recipient-file` counts when the pair is made: later it may only repeat
/// what the pair has.
fn missing_extras(store: &Keystore, pair: &str, name: &str, extras: &[String]) -> Result<()> {
    let has = store.recipients_of(pair)?;
    if let Some(missing) = extras.iter().find(|r| !has.contains(r)) {
        bail!(
            "the new pair of {name:?} is made already, without the recipient {} — run this without \
             --recipient-file, then: ai-env keys add-recipient {name} RECIPIENT --rekey DIR",
            shown(missing)
        );
    }
    Ok(())
}

// ---- the files --------------------------------------------------------------

/// A container a walk came upon.
struct Found {
    path: PathBuf,
    /// The file itself, when `path` leads to it through a link.
    real: PathBuf,
    /// The keys of this keystore that open it.
    keys: Vec<String>,
    /// The length of its plaintext.
    bytes: usize,
    /// It lies under none of the folders walked: a link leads to it.
    outside: bool,
}

/// Every container under `dirs`, and the folders and files that could not be
/// looked at.
fn look(store: &Keystore, dirs: &[PathBuf]) -> (Vec<Found>, Vec<Place>) {
    let (places, mut unseen) = containers_under(dirs);
    let mut found: Vec<Found> = Vec::new();
    for Place { path, real } in places {
        if real.to_string_lossy().ends_with(UNWRITTEN) {
            continue;
        }
        let read = load_container(&real).and_then(|cont| Ok((keys_of_file(store, &cont)?, cont)));
        let Ok((keys, cont)) = read else {
            unseen.push(Place { path, real });
            continue;
        };
        let bytes = container::plaintext_len(&cont.data).unwrap_or(0);
        let outside = !under(dirs, &real);
        found.push(Found { path, real, keys, bytes, outside });
    }
    unseen.sort_by(|a, b| a.path.cmp(&b.path));
    (found, unseen)
}

/// Why a file of the old key is not taken over by a key whose files hold
/// `limit` bytes; `None` when it is.
fn left_because(file: &Found, limit: usize) -> Option<String> {
    if file.keys.len() > 1 {
        return Some(format!(
            "several keys of this Mac open it ({}): it is left as it is",
            file.keys.join(", ")
        ));
    }
    if file.outside {
        let parent = file.real.parent().unwrap_or(&file.real);
        return Some(format!(
            "a link to {}, outside the folders given: to take it over, give this one too: {}",
            file.real.display(),
            for_shell(parent)
        ));
    }
    (file.bytes > limit).then(|| {
        format!(
            "it holds {} bytes, and a file sealed to the post-quantum key holds at most {limit}: it \
             stays sealed to the old key until you split it",
            file.bytes
        )
    })
}

/// The files of `old` among `found`, shown with every other container: those
/// `new`, whose files hold `limit` bytes, takes over.
fn list(
    found: Vec<Found>,
    unseen: &[Place],
    (old, new): (&str, &str),
    limit: usize,
) -> Result<Vec<Found>> {
    let (mut todo, mut left) = (Vec::new(), 0);
    for file in found {
        let path = file.path.display();
        if !file.keys.iter().any(|k| k == old) {
            match file.keys.first() {
                Some(key) if key == new => outln!("{path}  (key {key:?}: re-encrypted already)"),
                Some(key) => outln!("{path}  (key {key:?}: stays as it is)"),
                None => outln!("{path}  (no key of this Mac: stays as it is)"),
            }
        } else if let Some(why) = left_because(&file, limit) {
            outln!("{path}  (key {old:?}) — SKIPPED: {why}");
            left += 1;
        } else {
            outln!("{path}  (key {old:?})");
            todo.push(file);
        }
    }
    outln!("{} file(s) of key {old:?}: {} to re-encrypt, {left} skipped", todo.len() + left, todo.len());
    if let Some(line) = unseen_line(unseen) {
        outln!("{line}");
    }
    Ok(todo)
}

/// Files of `old`, re-encrypted to `new` once their new text has proven to open
/// to the same bytes. A file that fails stays as it was and the others go on.
/// The bridge opens its credentials with one key by name: while that is still
/// the old one they go last, and all of them or none ([`WAITED`]).
fn take_over(
    store: &Keystore,
    age: &AgeTool,
    todo: &[Found],
    (old, old_identity): (&str, &Zeroizing<String>),
    (new, new_identity): (&str, &Zeroizing<String>),
    work: &mut Work,
) {
    // Equal files stay equal: the bridge tells by that which account is in use.
    let mut texts: Vec<(String, String)> = Vec::new();
    let mut reseal = |file: &Found| -> Result<(String, String)> {
        let text = still_sealed_to(store, file, old)?;
        if let Some(known) = texts.iter().find(|(before, _)| *before == text) {
            return Ok(known.clone());
        }
        let cont = container::read(&text)?;
        let plaintext = age.decrypt_with_identity_string(old_identity, &cont.data)?;
        let digest = Sha256::digest(&*plaintext);
        let ciphertext = age.encrypt(&store.recipients_path(new), &plaintext)?;
        drop(plaintext);
        let opened = age.decrypt_with_identity_string(new_identity, &ciphertext)?;
        if Sha256::digest(&*opened) != digest {
            bail!("sealed to the new key it does not open to the same bytes");
        }
        let sealed = sealed_to(store, &text, &ciphertext, new)?;
        texts.push((text.clone(), sealed.clone()));
        Ok((text, sealed))
    };
    let mut ended = |file: &Found, result: Result<()>| match result {
        Ok(()) => {
            say(&format!("re-encrypted {}", file.path.display()));
            work.done.push(file.real.clone());
        }
        Err(e) => {
            warn(&format!("FAILED {} — {e} (the file is as it was)", file.path.display()));
            work.failed.push((file.real.clone(), e.to_string()));
        }
    };
    let bridge = bridge_credentials().filter(|_| new == next(old));
    let (credentials, others): (Vec<&Found>, Vec<&Found>) =
        todo.iter().partition(|f| bridge.as_ref().is_some_and(|dir| f.real.starts_with(dir)));
    for file in others {
        let result = reseal(file).and_then(|(before, after)| replace(file, &before, &after));
        ended(file, result);
    }
    let sealed: Vec<Result<(String, String)>> = credentials.iter().map(|f| reseal(f)).collect();
    let mut fault = sealed.iter().any(Result::is_err);
    let mut written: Vec<(&Found, String, String)> = Vec::new();
    let mut results: Vec<Result<()>> = Vec::new();
    for (file, texts) in credentials.iter().zip(sealed) {
        results.push(texts.and_then(|(before, after)| {
            if fault {
                bail!("{WAITED}");
            }
            replace(file, &before, &after).inspect_err(|_| fault = true)?;
            written.push((file, before, after));
            Ok(())
        }));
    }
    if fault {
        for (file, before, after) in &written {
            if let Err(e) = replace(file, after, before) {
                warn(&format!(
                    "{} is sealed to {new:?} already and could not be put back: {e}",
                    file.path.display()
                ));
            }
        }
    }
    for (file, result) in credentials.into_iter().zip(results) {
        let result = result.and_then(|()| {
            if fault {
                bail!("{WAITED}");
            }
            Ok(())
        });
        ended(file, result);
    }
}

/// The file's text now, held to what the walk found.
fn still_sealed_to(store: &Keystore, file: &Found, key: &str) -> Result<String> {
    let text = fs::read_to_string(&file.real)?;
    let keys = container::read(&text).and_then(|cont| keys_of_file(store, &cont));
    match keys {
        Ok(keys) if keys == [key] => Ok(text),
        _ => bail!("it was changed since it was listed"),
    }
}

/// `text` with the new payload, which `key` must be the one key to open.
fn sealed_to(store: &Keystore, text: &str, ciphertext: &[u8], key: &str) -> Result<String> {
    let sealed = container::with_ciphertext(text, ciphertext)?;
    if keys_of_file(store, &container::read(&sealed)?)? != [key] {
        bail!("age did not seal it to the enclave key of {key:?}");
    }
    Ok(sealed)
}

fn replace(file: &Found, before: &str, after: &str) -> Result<()> {
    // Sealing takes a moment (a Touch ID more), in which an editor may save.
    if fs::read_to_string(&file.real)? != before {
        bail!("it was changed while it was re-encrypted");
    }
    let mode = fs::metadata(&file.real)?.permissions().mode() & 0o7777;
    write_over(&file.real, after.as_bytes(), mode)
}

// ---- the steps --------------------------------------------------------------

/// Everything that can be checked, then the old identity, the new pair and the
/// files. An error before the pair is whole leaves the keystore as it was.
fn begin(
    store: &Keystore,
    age: &AgeTool,
    name: &str,
    extras: &[String],
    label: Option<&str>,
    record: &Record,
    work: &mut Work,
) -> Result<()> {
    let (new, old) = (next(name), classic(name));
    validate_key_name(&old)?; // the longer of the two
    let Some(recovery) = store.recovery_recipient_of(name)? else {
        bail!(
            "key {name:?} has no recovery identity (--no-recovery), and a rotation opens the files \
             with it. Make a new key (ai-env keygen NEW), then for each file: ai-env decrypt --force \
             FILE, ai-env encrypt -k NEW FILE"
        );
    };
    store.check_own_recipients(name)?;
    let (found, unseen) = look(store, &record.dirs);
    let plugin = new_key_plugin(age)?;
    if let Some(why) = macos_fault() {
        bail!("{why} — update macOS (nothing was changed; the keys you have keep working)");
    }
    let limit = rehearse(store, age, &plugin, extras).map_err(|e| match e {
        CliError::Msg(why) => CliError::Msg(format!(
            "the trial of a post-quantum key on this Mac failed, so nothing was changed: {why}"
        )),
        other => other,
    })?;
    let todo = list(found, &unseen, (name, &new), limit)?;
    bridge_files_covered(store, name, &todo, record)?;
    let elsewhere: Vec<Found> = look(store, &configured(&record.dirs))
        .0
        .into_iter()
        .filter(|f| f.keys.iter().any(|k| k == name) && !under(&record.dirs, &f.real))
        .collect();
    for file in elsewhere {
        let parent = file.real.parent().unwrap_or(&file.real);
        outln!(
            "NOT under the folders given, and of key {name:?} too: {} (to take it along: --rekey {})",
            file.path.display(),
            for_shell(parent)
        );
    }
    say_dropped(store, name, &recovery)?;
    outln!(
        "\nKey {name:?} gets a post-quantum pair of the same name. You are asked for:\n{}  - to save \
         the NEW recovery identity in Strongbox, and to paste it back\n  - one Touch ID at the end\n\
         Until the new pair is whole nothing is changed.\n",
        if todo.is_empty() {
            String::new()
        } else {
            format!(
                "  - the recovery identity {name:?} has now{}: it opens the files, without a Touch \
                 ID for each\n",
                strongbox(store, name)
            )
        }
    );
    // Before the pair is made: without it no file could follow.
    let old_identity = if todo.is_empty() {
        None
    } else {
        let what = format!("the recovery identity {name:?} has now");
        Some(ask_identity(age, &what, &recovery, "nothing was changed")?)
    };
    let access = store
        .load_meta(name)
        .map(|m| m.access_control)
        .filter(|a| ACCESS_CONTROLS.contains(&a.as_str()));
    let access = match access {
        Some(access) => access,
        None => {
            let usual = "any-biometry-or-passcode";
            outln!(
                "The access control of the old key is not known (its meta.toml does not tell): the \
                 new one gets {usual}."
            );
            usual.into()
        }
    };
    outln!("The recovery identity below is NEW. {}.", keep_old(store, name));
    let new_identity = make_pair(store, age, &plugin, &access, extras, label, record)?;
    say(&format!("the new pair is made (access control: {access}), for now as key {new:?}"));
    if let Some(old_identity) = old_identity {
        take_over(store, age, &todo, (name, &old_identity), (&new, &new_identity), work);
    }
    Ok(())
}

/// The files of a rotation whose pair exists: both recovery identities are
/// asked for when there are any.
fn go_on(
    store: &Keystore,
    age: &AgeTool,
    name: &str,
    old: &str,
    new: &str,
    record: &Record,
    work: &mut Work,
) -> Result<()> {
    let limit = container::max_plaintext(&store.recipients_of(new)?);
    let (found, unseen) = look(store, &record.dirs);
    let todo = list(found, &unseen, (old, new), limit)?;
    if old == name {
        bridge_files_covered(store, name, &todo, record)?;
    }
    if todo.is_empty() {
        return Ok(());
    }
    // What would go wrong with every file is refused before a paste.
    if let Some(why) = age.plugin_se_too_old() {
        bail!("{why} (nothing was changed)");
    }
    age.encrypt(&store.recipients_path(new), b"ai-env rotation probe")?;
    let by_touch_id = format!(
        "ai-env rekey DIR --to {name} (a Touch ID for each file{})",
        if old == name { "; it seals them to the old key again" } else { "" }
    );
    let recovery = |key: &str| {
        store.recovery_recipient_of(key)?.ok_or_else(|| {
            CliError::Msg(format!("key {key:?} has no recovery identity — use {by_touch_id}"))
        })
    };
    let (old_recipient, new_recipient) = (recovery(old)?, recovery(new)?);
    if old == name {
        say_dropped(store, name, &old_recipient)?;
    }
    let unchanged = format!("nothing was changed. Without it: {by_touch_id}");
    let old_identity = ask_identity(
        age,
        &format!("the OLD recovery identity of {name:?}{}", strongbox(store, old)),
        &old_recipient,
        &unchanged,
    )?;
    let new_identity = ask_identity(
        age,
        &format!("the NEW recovery identity of {name:?}{}", strongbox(store, new)),
        &new_recipient,
        &unchanged,
    )?;
    take_over(store, age, &todo, (old, &old_identity), (new, &new_identity), work);
    Ok(())
}

/// `what`, pasted, held to its recipient: three tries.
fn ask_identity(
    age: &AgeTool,
    what: &str,
    expected: &str,
    otherwise: &str,
) -> Result<Zeroizing<String>> {
    for attempt in 1..=3 {
        let mut pasted = read_secret_from_tty(&format!("Paste {what} (attempt {attempt}/3): "))?;
        trim_in_place(&mut pasted);
        if pasted.is_empty() {
            continue;
        }
        match age.identity_to_recipient(&pasted) {
            Ok(recipient) if recipient == expected => return Ok(pasted),
            Ok(recipient) => tty_print(&format!(
                "that is another identity: its recipient is {}, not {}\n",
                shown(&recipient),
                shown(expected)
            )),
            Err(e) => tty_print(&format!("{e}\n")),
        }
    }
    bail!("{what} was not given — {otherwise}")
}

/// Proves with a throwaway key without Touch ID that this Mac makes a
/// post-quantum pair, seals to it and to `extras`, and opens the result.
/// Returns how much a file sealed to such a pair holds.
fn rehearse(store: &Keystore, age: &AgeTool, plugin: &Path, extras: &[String]) -> Result<usize> {
    const KEY: &str = "trial";
    let dir = tempfile::tempdir().map_err(|e| CliError::Msg(format!("tempdir: {e}")))?;
    let trial = Keystore::resolve(Some(dir.path().to_path_buf()))?;
    let (recovery, recipient) = age.keygen_recovery()?;
    let mut recipients =
        vec![create_se_identity(&trial, plugin, KEY, "none", KeyKind::PostQuantum)?, recipient];
    recipients.extend_from_slice(extras);
    write_atomic(&trial.recipients_path(KEY), format!("{}\n", recipients.join("\n")).as_bytes())?;
    let probe = b"ai-env rotation trial";
    let sealed = age.encrypt(&trial.recipients_path(KEY), probe)?;
    let cont = container::read(&container::write_checked(&sealed)?)?;
    if let Some(key) = keys_of_file(store, &cont)?.first() {
        bail!(
            "a recipient of --recipient-file is key {key:?} of this Mac: two of its keys would open \
             every file"
        );
    }
    if keys_of_file(&trial, &cont)? != [KEY] {
        bail!("age did not seal to the enclave key age-plugin-se made");
    }
    if age.decrypt_with_identity_string(&recovery, &sealed)?.as_slice() != probe
        || age.decrypt_to_bytes(&trial.identity_path(KEY), &sealed)?.as_slice() != probe
    {
        bail!("what was sealed did not open to the same bytes");
    }
    Ok(container::max_plaintext(&recipients))
}

/// Names the recipients of the old key that open nothing from now on.
fn say_dropped(store: &Keystore, name: &str, recovery: &str) -> Result<()> {
    for (recipient, note) in dropped(store, name, recovery)? {
        outln!(
            "DROPPED: {} ({note}) is a classic recipient of the old key and opens nothing sealed to \
             the new one; a post-quantum one can take its place (--recipient-file, or later ai-env \
             keys add-recipient)",
            shown(&recipient)
        );
    }
    Ok(())
}

/// The old key's recipients that are neither its enclave key nor its recovery
/// key, each with the comment above it in recipients.txt.
fn dropped(store: &Keystore, name: &str, recovery: &str) -> Result<Vec<(String, String)>> {
    let own = store.tag_recipient_of(name)?;
    let text = fs::read_to_string(store.recipients_path(name))?;
    let (mut out, mut note) = (Vec::new(), "");
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(comment) = line.strip_prefix('#') {
            note = comment.trim().trim_end_matches(':');
        } else {
            let decoded = decode_recipient(line).ok();
            if line != recovery && (decoded.is_none() || decoded != own) {
                out.push((line.to_string(), if note.is_empty() { "no note" } else { note }.into()));
            }
            note = "";
        }
    }
    Ok(out)
}

/// The new pair, by keygen's ceremony in a keystore of its own, and then by one
/// rename as `NAME-next`. Returns its recovery identity as it was pasted back.
fn make_pair(
    store: &Keystore,
    age: &AgeTool,
    plugin: &Path,
    access: &str,
    extras: &[String],
    label: Option<&str>,
    record: &Record,
) -> Result<Zeroizing<String>> {
    let (name, new) = (record.key.as_str(), next(&record.key));
    let root = store.key_dir(STAGING);
    let staging = Keystore::resolve(Some(root.clone()))?;
    let made = (|| -> Result<Zeroizing<String>> {
        let recovery = age.keygen_recovery()?;
        let enclave = create_se_identity(&staging, plugin, &new, access, KeyKind::PostQuantum)?;
        let date = today_string();
        let mut recipients = format!(
            "# ai-env key {name}  (created {date})\n# Secure Enclave (daily, Touch ID):\n{enclave}\n"
        );
        let mut meta = KeyMeta {
            created: date.clone(),
            access_control: access.to_string(),
            recovery_recipient: None,
            strongbox_entry: None,
            recovery_verified: None,
            // Files no rotation reached open with it alone: a later sweep takes it.
            replaced_recovery: store.recovery_recipient_of(name)?,
        };
        let entry = entry_name(name, &recovery.1);
        let pasted = run_recovery_ceremony(age, name, entry, recovery, &mut recipients, &mut meta)?;
        for extra in extras {
            let label = label.unwrap_or("additional recipient");
            recipients.push_str(&format!("# added {date}: {label}\n{extra}\n"));
        }
        write_atomic(&staging.recipients_path(&new), recipients.as_bytes())?;
        staging.save_meta(&new, &meta)?;
        save_record(&staging, &new, UNFINISHED, record)?;
        staging.check_own_recipients(&new)?;
        prove_key(&staging, age, &new, Some(&pasted))?;
        fs::rename(staging.key_dir(&new), store.key_dir(&new))?;
        sync_folder(store.key_dir(&new).parent());
        Ok(pasted)
    })();
    let _ = fs::remove_dir_all(&root);
    made
}

/// `NAME` becomes `NAME-classic`, then `NAME-next` becomes `NAME`. The old
/// key's record is written before the first rename: a `NAME-classic` without
/// one is not from here.
fn swap_names(store: &Keystore, name: &str, record: &Record) -> Result<()> {
    let (new, old) = (next(name), classic(name));
    let rename = |from: &str, to: &str| {
        fs::rename(store.key_dir(from), store.key_dir(to)).map_err(|e| {
            CliError::Msg(format!(
                "cannot rename key {from:?} to {to:?} in {}: {e}. Every file opens as it is; fix \
                 that, then go on with: {}",
                store.root().join("keys").display(),
                again(name, &record.dirs)
            ))
        })
    };
    if store.key_exists(name) {
        save_record(store, name, REPLACED, record)?;
        rename(name, &old)?;
    }
    rename(&new, name)?;
    sync_folder(store.key_dir(name).parent());
    Ok(())
}

/// One Touch ID: the new enclave key opens a file of its own, which ends the
/// rotation. That it opens to the right bytes was proven when it was sealed.
fn prove_enclave_key(
    store: &Keystore,
    age: &AgeTool,
    name: &str,
    record: &Record,
    work: &Work,
) -> Result<()> {
    let ours = |path: &PathBuf| {
        let cont = load_container(path).ok()?;
        (keys_of_file(store, &cont).ok()? == [name]).then_some((path.display().to_string(), cont.data))
    };
    let file = match work.done.iter().find_map(ours) {
        Some(file) => Some(file),
        None => look(store, &record.dirs).0.iter().find_map(|f| ours(&f.real)),
    };
    let (what, sealed) = match file {
        Some(file) => file,
        None => {
            let probe = b"ai-env rotation probe";
            ("a probe".into(), age.encrypt(&store.recipients_path(name), probe)?)
        }
    };
    say(&format!("Touch ID: the new enclave key of {name:?} opens {what}"));
    if let Err(e) = age.decrypt_to_bytes(&store.identity_path(name), &sealed) {
        warn(&format!(
            "the new pair is in place and its recovery identity opens every file re-encrypted, but \
             its enclave key has not opened one yet. Try again with: {}",
            again(name, &record.dirs)
        ));
        if !matches!(e, CliError::Cancelled) {
            warn(&make_anew(store, name, record));
        }
        return Err(e);
    }
    fs::remove_file(store.key_dir(name).join(UNFINISHED))?;
    Ok(())
}

/// The way out when the new enclave key never opens a file: another one for the
/// same recovery identity.
fn make_anew(store: &Keystore, name: &str, record: &Record) -> String {
    let access = store.load_meta(name).map(|m| format!(" --access-control {}", m.access_control));
    let mut command = format!("ai-env keys restore {name}{}", access.unwrap_or_default());
    let mut folders = record.dirs.iter();
    let first = folders.next().map_or_else(|| "DIR".into(), |dir| for_shell(dir));
    command.push_str(&format!(" --rekey {first}"));
    for dir in folders {
        command.push_str(&format!(", ai-env keys restore {name} --rekey {}", for_shell(dir)));
    }
    let added = store.recipients_of(name).map_or(0, |r| r.len().saturating_sub(2));
    let added = if added == 0 {
        String::new()
    } else {
        format!(
            ". The {added} recipient(s) added to the key go with it: note them before (ai-env keys \
             show {name}) and add them again (ai-env keys add-recipient {name} RECIPIENT --rekey DIR)"
        )
    };
    format!(
        "if it never does, make another enclave key: ai-env keys forget {name} --yes, then with the \
         NEW recovery identity {command}{added}"
    )
}

// ---- what still needs the old key -------------------------------------------

/// `file` is a real path. A folder of a record may be a link by now, or have
/// other letters.
fn under(dirs: &[PathBuf], file: &Path) -> bool {
    dirs.iter().any(|dir| file.starts_with(dir.canonicalize().as_ref().unwrap_or(dir)))
}

#[cfg(feature = "bridge")]
fn bridge_credentials() -> Option<PathBuf> {
    let dir = crate::bridge::config::Paths::resolve().ok()?.credentials();
    dir.canonicalize().ok()
}

#[cfg(not(feature = "bridge"))]
fn bridge_credentials() -> Option<PathBuf> {
    None
}

/// The folders the configuration names: that of the `.ai-env.toml` which
/// applies here or in one of `dirs` (never the whole home folder), and the
/// bridge's credentials.
fn configured(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").and_then(|h| PathBuf::from(h).canonicalize().ok());
    let mut out: Vec<PathBuf> = Vec::new();
    for start in std::env::current_dir().iter().chain(dirs) {
        if let Ok(Some((_, dir))) = config::discover(start) {
            if let Some(dir) = dir.canonicalize().ok().filter(|d| Some(d) != home.as_ref()) {
                out.push(dir);
            }
        }
    }
    out.extend(bridge_credentials());
    out.sort();
    out.dedup();
    out
}

/// The bridge opens its credentials with the key its config names, not by
/// their tags: once `NAME` is the new pair, one still sealed to the old key
/// would not open there.
fn bridge_files_covered(
    store: &Keystore,
    name: &str,
    todo: &[Found],
    record: &Record,
) -> Result<()> {
    let Some(dir) = bridge_credentials() else { return Ok(()) };
    let (found, _) = look(store, std::slice::from_ref(&dir));
    let missed = found
        .iter()
        .find(|f| f.keys.iter().any(|k| k == name) && !todo.iter().any(|t| t.real == f.real));
    let Some(file) = missed else { return Ok(()) };
    if under(&record.dirs, &file.real) {
        bail!(
            "{} is one of the bridge's credentials, which it opens with key {name:?} by name, and it \
             would stay sealed to the old key (see SKIPPED above). Seal it again so that it can be \
             re-encrypted, or delete it if it is not used — nothing was changed",
            file.path.display()
        );
    }
    let mut dirs = record.dirs.clone();
    dirs.push(dir);
    bail!(
        "{} is one of the bridge's credentials, which it opens with key {name:?} by name: they have \
         to be re-encrypted with the rest. Run: {} — nothing was changed",
        file.path.display(),
        again(name, &dirs)
    )
}

/// The names are not swapped while one of the bridge's credentials is sealed to
/// the old key, because it failed or was saved meanwhile: under the name `NAME`
/// the bridge would not open it.
fn credentials_moved(store: &Keystore, name: &str, record: &Record, work: &Work) -> Result<()> {
    let Some(dir) = bridge_credentials() else { return Ok(()) };
    let (found, _) = look(store, &[dir]);
    let of = |key: &str| -> Vec<&Found> {
        found.iter().filter(|f| f.keys.iter().any(|k| k == key)).collect()
    };
    let (left, gone) = (of(name), of(&next(name)));
    // The one that kept the others, if it is known.
    let cause = left.iter().find_map(|f| {
        let (_, why) = work.failed.iter().find(|(path, why)| *path == f.real && why != WAITED)?;
        Some((*f, format!(" ({why})")))
    });
    let Some((file, why)) = cause.or_else(|| Some((*left.first()?, String::new()))) else {
        return Ok(());
    };
    let now = if gone.is_empty() {
        "and every file opens as before".to_string()
    } else {
        format!(
            "but {} of them, sealed to the new pair already, the bridge does not open before the \
             rotation is done",
            gone.len()
        )
    };
    bail!(
        "{} is still sealed to the old key{why}, and the bridge opens its credentials with key \
         {name:?} by name: so {name:?} stays the old key, {now}. Fix the cause (one that is not used \
         can be deleted), then go on with: {}",
        file.path.display(),
        again(name, &record.dirs)
    )
}

/// What still needs `key` in every folder the rotation was given and the
/// configuration names: each file with the reason, how many files no key of
/// this Mac opens, and what was not looked at.
struct Needing {
    files: Vec<(PathBuf, String)>,
    nobodys: usize,
    looked: Vec<PathBuf>,
    unseen: Vec<Place>,
}

fn needing(store: &Keystore, key: &str, record: &Record, work: &Work) -> Needing {
    let mut looked = record.dirs.clone();
    looked.extend(configured(&record.dirs));
    looked.sort();
    looked.dedup();
    let limit = match store.recipients_of(&record.key) {
        Ok(recipients) => container::max_plaintext(&recipients),
        Err(_) => container::MAX_PLAINTEXT,
    };
    let (found, unseen) = look(store, &looked);
    let files = found
        .iter()
        .filter(|f| f.keys.iter().any(|k| k == key))
        .map(|f| {
            let failed = work.failed.iter().find(|(path, _)| *path == f.real);
            let why = failed
                .map(|(_, why)| format!("it failed: {why}"))
                .or_else(|| left_because(f, limit))
                .unwrap_or_else(|| "not re-encrypted yet".into());
            (f.path.clone(), why)
        })
        .collect();
    let nobodys = found.iter().filter(|f| f.keys.is_empty()).count();
    Needing { files, nobodys, looked, unseen }
}

fn report(store: &Keystore, name: &str, record: &Record, work: &Work) {
    let old = classic(name);
    let Needing { files, nobodys, looked, unseen } = needing(store, &old, record, work);
    let looked: Vec<String> = looked.iter().map(|d| d.display().to_string()).collect();
    say(&format!(
        "{} file(s) re-encrypted by this run. Looked at: {}",
        work.done.len(),
        looked.join(", ")
    ));
    if let Some(line) = unseen_line(&unseen) {
        say(&line);
    }
    if files.is_empty() {
        say(&format!(
            "No file there needs the old key. When no other folder has one, its handle on this Mac \
             can go: ai-env keys forget {old} --yes"
        ));
    } else {
        say(&format!("Still sealed to the old key, {old:?}, which opens them as before:"));
        for (path, why) in &files {
            say(&format!("  {} — {why}", path.display()));
        }
        say(&format!(
            "Take files over with this command again, or with a Touch ID for each: ai-env rekey DIR \
             --to {name}"
        ));
    }
    if nobodys > 0 {
        say(&format!(
            "{nobodys} file(s) there open with no key of this Mac. One that {name:?} had before (sealed \
             to an earlier enclave key) opens with the recovery identity it has now or with its OLD \
             one: ai-env keys restore {name} --rekey DIR takes either"
        ));
    }
    say(&format!(
        "{}. That goes for copies in git history and in backups too. They keep the old ciphertext, \
         which a future quantum computer could open: a secret that must stay secret beyond that has \
         to be replaced at its source.",
        keep_old(store, name)
    ));
}

// ---- the other commands that meet a rotation --------------------------------

/// `keys forget`: a key of a rotation goes only when nothing depends on it.
/// The lock is held until the key is gone.
pub fn may_forget(store: &Keystore, name: &str) -> Result<Option<fs::File>> {
    check_records(store, name)?;
    let rotation = pair_of(store, &next(name))
        .or_else(|| unproven(store, name))
        .or_else(|| pair_of(store, name))
        .or_else(|| replaced(store, name));
    let Some(record) = rotation else { return Ok(None) };
    let lock = lock(store)?;
    let key = record.key.as_str();
    let pair_waits = pair_of(store, &next(key)).is_some();
    // The new pair itself may go before its Touch ID, as any key may: that is
    // the way out when the enclave key does not work.
    let needed = if name == key {
        pair_waits
    } else if name == classic(key) {
        pair_waits || unproven(store, key).is_some()
    } else {
        !store.key_exists(key)
    };
    if needed {
        bail!(
            "the rotation of {key:?} is not finished and needs {name:?} — finish it first: {} — \
             nothing was changed",
            again(key, &record.dirs)
        );
    }
    if name == key {
        return Ok(Some(lock));
    }
    let none = Work { done: Vec::new(), failed: Vec::new() };
    let Needing { files, unseen, .. } = needing(store, name, &record, &none);
    if let Some(line) = unseen_line(&unseen) {
        warn(&line);
    }
    // Every place counts for the new pair: nobody may have used its recovery
    // identity yet. Not one that a link leads to outside the folders given, where
    // a rotation seals nothing. The old one opens what is left of the old key.
    let away = unseen.iter().find(|Place { path, real }| {
        if name == next(key) { under(&record.dirs, real) } else { record.dirs.contains(path) }
    });
    if let Some(place) = away.filter(|_| files.is_empty()) {
        let file = if name == next(key) { UNFINISHED } else { REPLACED };
        bail!(
            "{} cannot be looked at now, and the rotation of {key:?} was given that folder or one \
             above it: a file there may need key {name:?}, so it is kept. Connect it, make it readable \
             or mend it, and run this again; if it is gone for good, take the folder out of `dirs` in \
             {} first",
            place.path.display(),
            store.key_dir(name).join(file).display()
        );
    }
    if files.is_empty() {
        return Ok(Some(lock));
    }
    for (path, why) in &files {
        warn(&format!("{} — {why}", path.display()));
    }
    let first =
        if store.key_exists(key) { String::new() } else { format!(" {}.", make_again(key)) };
    bail!(
        "{} file(s) named above still need key {name:?}, so it is kept. KEEP its recovery identity \
         too{}.{first} Take the files over with ai-env rekey DIR --to {key} (a Touch ID for each), and \
         see what is left with: {}",
        files.len(),
        strongbox(store, name),
        again(key, &record.dirs)
    )
}

/// `keygen` and `keys restore` leave a name alone that a rotation is about to
/// give to its new pair.
pub fn name_is_free(store: &Keystore, name: &str) -> Result<()> {
    check_records(store, name)?;
    if let Some(record) = pair_of(store, &next(name)) {
        bail!(
            "the rotation of {name:?} is not finished and will use the name — finish it first: {}",
            again(name, &record.dirs)
        );
    }
    Ok(())
}

/// What the doctor says of a key: a damaged record, a rotation to go on with, an
/// old key whose files wait, or a classic key.
pub fn doctor_note(store: &Keystore, name: &str) -> Option<String> {
    if let Some(why) = damaged(store, name) {
        return Some(format!("key {name}: {why}"));
    }
    let waits = |key: &str, record: &Record| {
        format!(
            "the rotation of key {key} is not finished (keep its old and its new recovery \
             identity)  <- {}",
            again(key, &record.dirs)
        )
    };
    if let Some(record) = unproven(store, name).or_else(|| pair_of(store, &next(name))) {
        return Some(waits(name, &record));
    }
    if let Some(record) = pair_of(store, name) {
        // Said beside `NAME`, while there is one.
        return (!store.key_exists(&record.key)).then(|| waits(&record.key, &record));
    }
    if store.kind_of(name) != Some(KeyKind::Classic) {
        return None;
    }
    Some(match replaced(store, name) {
        Some(Record { key, .. }) => {
            let first = if store.key_exists(&key) {
                String::new()
            } else {
                format!("make {key} again with its NEW recovery identity (ai-env keys restore {key}), ")
            };
            format!(
                "key {name} is the classic key that {key} replaced (keep its recovery identity: it \
                 opens every copy sealed to it)  <- {first}take its last files over (ai-env rekey DIR \
                 --to {key}), then ai-env keys forget {name} --yes"
            )
        }
        None => format!(
            "key {name} is classic: a future quantum computer could open its files  <- {}",
            again(name, &[])
        ),
    })
}

/// The command that ends the use of the classic key at `recipients_file`.
pub fn way_out(name: &str, recipients_file: &Path) -> String {
    let text = fs::read_to_string(recipients_file.with_file_name(REPLACED)).unwrap_or_default();
    match toml::from_str::<Record>(&text) {
        Ok(record) if name == classic(&record.key) => {
            format!("ai-env rekey DIR --to {} takes them over", record.key)
        }
        _ => format!("{} replaces it", again(name, &[])),
    }
}

/// `rekey DIR --to NAME`: files of the rotation's other key, by Touch ID. After
/// a rotation that is the old key's; before its renames the new pair's, back to
/// the classic key, for a user who lost the new recovery identity.
pub fn rekey_to(
    store: &Keystore,
    age: &AgeTool,
    dir: &Path,
    to: &str,
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    let dir = folder(dir)?;
    let _lock = lock(store)?;
    check_records(store, to)?;
    name_half_made(store);
    if !store.key_exists(to) {
        name_is_free(store, to)?;
        return Err(no_key(store, to));
    }
    let (new, old) = (next(to), classic(to));
    let from = if pair_of(store, &new).is_some() {
        new
    } else if replaced(store, &old).is_some() && store.key_exists(&old) {
        old
    } else {
        bail!(
            "--to takes over files of the key that `ai-env keys rotate {to}` replaced, and {to:?} \
             has replaced none that is here. Without --to, ai-env rekey re-encrypts each file with \
             its own key{}",
            with_old_identity(store, to).map(|way| format!(". {way}")).unwrap_or_default()
        );
    };
    store.check_own_recipients(to)?;
    let limit = container::max_plaintext(&store.recipients_of(to)?);
    let (found, unseen) = look(store, &[dir]);
    let todo = list(found, &unseen, (&from, to), limit)?;
    if dry_run || todo.is_empty() {
        if dry_run {
            outln!("(dry run: {} file(s) would be re-encrypted to key {to:?})", todo.len());
        }
        return Ok(());
    }
    if todo.len() > 10 && !yes {
        bail!(
            "{0} files — that is {0} Touch ID prompts (the enclave never caches biometry). Re-run \
             with --yes to proceed",
            todo.len()
        );
    }
    if let Some(why) = age.plugin_se_too_old() {
        bail!("{why} (nothing was changed)");
    }
    let keep = format!(
        "KEEP the recovery identity of {from:?}{}: the one of {to:?} does not open a file still \
         sealed to that key",
        strongbox(store, &from)
    );
    for (done, file) in todo.iter().enumerate() {
        let result = (|| -> Result<()> {
            let text = still_sealed_to(store, file, &from)?;
            let cont = container::read(&text)?;
            let plaintext = age.decrypt_to_bytes(&store.identity_path(&from), &cont.data)?;
            let ciphertext = age.encrypt(&store.recipients_path(to), &plaintext)?;
            // Opening it would be a second Touch ID: its tags and its length
            // are what can be checked without one.
            if container::plaintext_len(&ciphertext) != Some(plaintext.len()) {
                bail!("sealed to key {to:?} it has not the same length");
            }
            replace(file, &text, &sealed_to(store, &text, &ciphertext, to)?)
        })();
        if let Err(e) = result {
            warn(&format!(
                "stopped at {} after {done} of {} file(s) — run the same command again for the rest",
                file.path.display(),
                todo.len()
            ));
            warn(&keep);
            return Err(e);
        }
        say(&format!("re-encrypted {} to key {to:?}", file.path.display()));
    }
    say(&keep);
    Ok(())
}
