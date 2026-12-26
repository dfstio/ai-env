//! Subcommand implementations.
use crate::age_cmd::AgeTool;
use crate::bail;
use crate::container;
use crate::errors::{CliError, Result};
use crate::git;
use crate::select;
use crate::store::{check_clobber, shown, write_atomic, write_atomic_as, KeyKind, Keystore};
use ai_env_age::{parse, Recipient, StanzaKind};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{ErrorKind, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// `println!` panics on a closed pipe (`ai-env doctor | head`); this routes
/// status output through the same error path as data output, so a broken pipe
/// becomes the documented exit 0. (Carried verbatim from menv v1.)
pub fn outln(args: std::fmt::Arguments<'_>) -> Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_fmt(args)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Status-line printer for any module (`use crate::outln;`): routes through
/// [`outln`] so a closed pipe becomes the documented exit 0.
#[macro_export]
macro_rules! outln {
    () => { $crate::commands::outln(format_args!(""))? };
    ($($arg:tt)*) => { $crate::commands::outln(format_args!($($arg)*))? };
}

// ---- encrypt ----------------------------------------------------------------

pub struct EncryptOpts {
    pub file: PathBuf,
    pub key: Option<String>,
    pub stdout: bool,
    pub force: bool,
}

pub fn encrypt(store: &Keystore, age: &AgeTool, opts: &EncryptOpts) -> Result<()> {
    let text = read_file_string(&opts.file)?;
    if container::has_marker(&text) {
        // The marker alone is not enough to claim success: a file that SAYS
        // it is encrypted but has a broken/missing payload must not be
        // reported as "already encrypted" (the user might then delete their
        // plaintext), and must not be re-encrypted over (its non-container
        // lines might be the only surviving content).
        return match container::read(&text) {
            Ok(_) => {
                outln!(
                    "{} is already encrypted (ai-env container) — nothing to do",
                    opts.file.display()
                );
                Ok(())
            }
            Err(e) => Err(CliError::Corrupt(format!(
                "{} carries the AI_ENV=1 marker but is NOT a valid container ({e}) — \
                 refusing to touch it; inspect it manually",
                opts.file.display()
            ))),
        };
    }
    // Warn (not refuse) when the plaintext will not survive `ai-env run`'s
    // strict dotenv parser — better to hear it now than after encrypting.
    if let Err(e) = crate::dotenv::parse(&text) {
        eprintln!(
            "warning: {} does not parse as a dotenv file ({e}) — `ai-env run` will not \
             be able to inject these variables (show/decrypt are unaffected)",
            opts.file.display()
        );
    }
    let plaintext = Zeroizing::new(text.into_bytes());
    let key = select::resolve_for_encrypt(store, opts.key.as_deref(), &opts.file, None)?;
    if let Some(why) = age.plugin_se_too_old() {
        eprintln!("warning: {why}. Until then this file opens with its recovery identity only");
    }
    let limit = container::max_plaintext(&store.recipients_of(&key)?);
    if plaintext.len() > limit {
        bail!(
            "{} is {} bytes; a file sealed to key {key:?} holds at most {limit} (docker's \
             64 KiB env-file line limit) — split the file",
            opts.file.display(),
            plaintext.len(),
        );
    }
    if plaintext.len() > container::WARN_PLAINTEXT {
        eprintln!(
            "warning: {} is {} bytes — approaching the {limit} a file sealed to key {key:?} holds",
            opts.file.display(),
            plaintext.len(),
        );
    }

    // Fail closed on unrecoverable keys: in-place encryption is about to
    // REPLACE the only plaintext copy.
    if store.recovery_recipient_of(&key)?.is_none() && !opts.force {
        return Err(CliError::Msg(format!(
            "key {key:?} has no recovery identity — if this Mac's enclave dies, the file \
             is gone forever. Use a key created with a recovery identity, or pass --force \
             to accept that risk"
        )));
    }

    let ciphertext = age.encrypt(&store.recipients_path(&key), &plaintext)?;
    let out_text = container::write_checked(&ciphertext)?;

    if opts.stdout {
        write_stdout(out_text.as_bytes())?;
        return Ok(());
    }
    write_atomic(&opts.file, out_text.as_bytes())?;
    eprintln!("encrypted {} in place with key {key:?}", opts.file.display());
    git::post_encrypt_advice(&opts.file)?;
    Ok(())
}

// ---- show / decrypt / run ---------------------------------------------------

pub struct DecryptOpts {
    pub file: PathBuf,
    pub output: Option<PathBuf>,
    pub key: Option<String>,
    pub identity: Option<PathBuf>,
    pub force: bool,
}

pub(crate) fn load_container(file: &Path) -> Result<container::Container> {
    load_text(file).map(|(_, cont)| cont)
}

/// [`load_container`], with the file's whole text.
fn load_text(file: &Path) -> Result<(String, container::Container)> {
    let text = read_file_string(file)?;
    if !container::has_marker(&text) {
        return Err(CliError::Corrupt(format!(
            "{} is not an ai-env encrypted file (no AI_ENV=1 marker) — is it still plaintext?",
            file.display()
        )));
    }
    let cont = container::read(&text)?;
    Ok((text, cont))
}

/// The single decrypt pipeline: container pre-flight (exit 6), tag-based key
/// resolution (exit 4) — both BEFORE age is spawned — then exactly one `-i`.
fn decrypt_ciphertext(
    store: &Keystore,
    age: &AgeTool,
    opts: &DecryptOpts,
    to_stdout: bool,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let cont = load_container(&opts.file)?;
    let identity_path = match &opts.identity {
        Some(path) => path.clone(), // recovery escape hatch: user-provided identity file
        None => {
            let key = select::resolve_for_decrypt(store, opts.key.as_deref(), &cont)?;
            store.identity_path(&key)
        }
    };
    if to_stdout {
        age.decrypt_to_stdout(&identity_path, &cont.data)?;
        Ok(None)
    } else {
        Ok(Some(age.decrypt_to_bytes(&identity_path, &cont.data)?))
    }
}

pub fn show(store: &Keystore, age: &AgeTool, opts: &DecryptOpts) -> Result<()> {
    decrypt_ciphertext(store, age, opts, true)?;
    Ok(())
}

pub fn decrypt(store: &Keystore, age: &AgeTool, opts: &DecryptOpts) -> Result<()> {
    let plaintext = decrypt_ciphertext(store, age, opts, false)?.expect("bytes mode");
    match &opts.output {
        Some(path) if path != Path::new("-") => {
            check_clobber(path, opts.force)?;
            write_private_file(path, &plaintext)?;
            eprintln!("wrote {}", path.display());
        }
        Some(_) => write_stdout(&plaintext)?,
        None => {
            // In-place restore to plaintext.
            if !opts.force {
                bail!(
                    "decrypt restores {} to PLAINTEXT in place — pass --force to confirm \
                     (or use -o FILE, or `ai-env show` to just print it)",
                    opts.file.display()
                );
            }
            write_atomic(&opts.file, &plaintext)?;
            eprintln!(
                "restored {} to plaintext — re-encrypt with `ai-env encrypt` when done",
                opts.file.display()
            );
        }
    }
    Ok(())
}

pub struct RunOpts {
    pub file: PathBuf,
    pub key: Option<String>,
    pub identity: Option<PathBuf>,
    pub command: Vec<String>,
}

/// The marker `ai-env as` (S8 operators, `bridge::identity`) leaves in its
/// command's environment: `deployer:<tail>` or `ops:<tail>` (the last four
/// characters of the key id in `AWS_ACCESS_KEY_ID`), `root` or `ambient`.
/// Not feature-gated: [`run`] drops it from a child whose decrypted container
/// sets `AWS_ACCESS_KEY_ID`, since it would then name a key the child no
/// longer has.
pub const RUNNER_MARKER: &str = "AI_ENV_BRIDGE_AS";

/// The centerpiece: run CMD with the decrypted variables injected. Secrets
/// travel only in the child's envp — never argv, never a file.
pub fn run(store: &Keystore, age: &AgeTool, opts: &RunOpts) -> Result<()> {
    if opts.command.is_empty() {
        bail!("nothing to run — usage: ai-env run [-f FILE] -- CMD [ARGS...]");
    }
    let dopts = DecryptOpts {
        file: opts.file.clone(),
        output: None,
        key: opts.key.clone(),
        identity: opts.identity.clone(),
        force: false,
    };
    let plaintext = decrypt_ciphertext(store, age, &dopts, false)?.expect("bytes mode");
    let text = std::str::from_utf8(&plaintext)
        .map_err(|_| CliError::Msg("decrypted content is not UTF-8".into()))?;
    let vars = crate::dotenv::parse(text)?;

    let mut cmd = run_child(&opts.command[0], &opts.command[1..], &vars);
    drop(plaintext);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec(); // only returns on failure
        Err(CliError::Msg(format!("cannot exec {:?}: {err}", opts.command[0])))
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status()?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

/// [`run`]'s child: `program args…` without the container's own variables,
/// with the decrypted ones, and without [`RUNNER_MARKER`] when they set
/// `AWS_ACCESS_KEY_ID` (an `ai-env run -f credentials/aws.env -- aws …` under
/// `ai-env as deployer`): the marker would name the key `ai-env as` gave, not
/// this one. Without such a key it is inherited as it is. A container never
/// sets the marker itself (only `ai-env as` does): its own value is skipped.
fn run_child(program: &str, args: &[String], vars: &[(String, String)]) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    for name in container::CONTAINER_VARS {
        cmd.env_remove(name);
    }
    for (k, v) in vars {
        if k == RUNNER_MARKER {
            continue;
        }
        cmd.env(k, v);
    }
    if vars.iter().any(|(k, _)| k == "AWS_ACCESS_KEY_ID") {
        cmd.env_remove(RUNNER_MARKER);
    }
    cmd
}

// ---- which / info -----------------------------------------------------------

pub fn which(store: &Keystore, file: &Path) -> Result<()> {
    let cont = load_container(file)?;
    let key = select::resolve_for_decrypt(store, None, &cont)?;
    outln!("{key}");
    Ok(())
}

pub fn info(store: &Keystore, file: &Path, json: bool) -> Result<()> {
    let cont = load_container(file)?;
    let header = parse(&cont.data)?;
    let resolved = select::resolve_for_decrypt(store, None, &cont).ok();
    let meta = resolved.as_deref().and_then(|k| store.load_meta(k));

    // The resolved key's recipient, to label ONLY the stanza that actually
    // matches it (a file can carry stanzas for several different SE keys).
    let resolved_recipient =
        resolved.as_deref().and_then(|k| store.tag_recipient_of(k).ok().flatten());
    let stanza_is_resolved = |s: &ai_env_age::Stanza| -> bool {
        resolved_recipient.as_ref().is_some_and(|recipient| s.matches(recipient))
    };

    if json {
        let stanzas: Vec<String> = header
            .stanzas
            .iter()
            .map(|s| {
                format!(
                    "{{\"type\":{},\"tag\":{},\"matches_key\":{}}}",
                    json_string(&s.type_name),
                    s.tag4().map_or("null".into(), |t| json_string(&hex::encode(t))),
                    stanza_is_resolved(s)
                )
            })
            .collect();
        outln!(
            "{{\"file\":{},\"version\":{},\"ciphertext_bytes\":{},\"stanzas\":[{}],\"key\":{}}}",
            json_string(&file.display().to_string()),
            cont.version,
            cont.data.len(),
            stanzas.join(","),
            resolved.as_deref().map_or("null".into(), json_string)
        );
        return Ok(());
    }

    outln!("{}", file.display());
    outln!("  format    : ai-env v{} (age container, {} bytes ciphertext)", cont.version, cont.data.len());
    outln!("  recipients: {}", header.stanzas.len());
    // The resolved key's recovery entry: what an untagged stanza presumably is.
    let recovery_entry = meta
        .as_ref()
        .filter(|m| m.recovery_recipient.is_some())
        .map(|m| m.strongbox_entry.as_deref().unwrap_or("?"));
    for (i, s) in header.stanzas.iter().enumerate() {
        let your_key = resolved.as_deref().filter(|_| stanza_is_resolved(s));
        let annotation = stanza_annotation(s.kind, your_key, recovery_entry);
        outln!("    [{i}] {:<10}{annotation}", s.type_name);
    }
    Ok(())
}

/// What `info` prints after a stanza's type: `your_key` is the key this
/// stanza matched (tagged kinds only), `recovery_entry` the Strongbox entry
/// of the resolved key's recovery identity, if it has one.
fn stanza_annotation(
    kind: StanzaKind,
    your_key: Option<&str>,
    recovery_entry: Option<&str>,
) -> String {
    match kind {
        StanzaKind::P256Tag | StanzaKind::P256TagV2 | StanzaKind::PivP256 => match your_key {
            Some(k) => format!("  <- your key {k:?} (Secure Enclave, Touch ID)"),
            None => "  (Secure Enclave — no matching key in this keystore)".into(),
        },
        StanzaKind::MlKem768P256Tag | StanzaKind::MlKem768P256TagV2 => match your_key {
            Some(k) => format!("  <- your key {k:?} (post-quantum, Secure Enclave, Touch ID)"),
            None => "  (post-quantum, Secure Enclave — no matching key in this keystore)".into(),
        },
        StanzaKind::X25519 | StanzaKind::MlKem768X25519 => match recovery_entry {
            Some(entry) => format!("  <- presumed recovery key (Strongbox: {entry})"),
            None if kind == StanzaKind::X25519 => "  (X25519 — unlabeled by design)".into(),
            None => "  (post-quantum — unlabeled by design)".into(),
        },
        StanzaKind::Scrypt => "  (passphrase)".into(),
        StanzaKind::SshEd25519 | StanzaKind::SshRsa => "  (SSH key)".into(),
        StanzaKind::Other => String::new(),
    }
}

// ---- keys -------------------------------------------------------------------

pub fn keys_list(store: &Keystore) -> Result<()> {
    let keys = store.keys();
    if keys.is_empty() {
        outln!("no keys — create one with: ai-env keygen NAME");
        return Ok(());
    }
    let default = store.default_key();
    for (name, meta) in keys {
        let mark = if default.as_deref() == Some(&name) { "*" } else { " " };
        let recovery = match (&meta.recovery_recipient, &meta.recovery_verified) {
            (None, _) => "NO RECOVERY".to_string(),
            (Some(_), Some(date)) => {
                let stale = days_since(date).map(|d| d > 90).unwrap_or(false);
                if stale {
                    format!("recovery verified {date} (STALE — run: ai-env verify-recovery {name})")
                } else {
                    format!("recovery verified {date}")
                }
            }
            (Some(_), None) => "recovery never verified".to_string(),
        };
        let kind = store.kind_of(&name).map_or("unknown".into(), |k| k.to_string());
        outln!("{mark} {name:<24} {kind:<13} {:<28} {recovery}", meta.access_control);
    }
    Ok(())
}

pub fn keys_show(store: &Keystore, name: &str) -> Result<()> {
    let meta = store
        .load_meta(name)
        .ok_or_else(|| CliError::NoKey(format!("key {name:?} does not exist")))?;
    outln!("key      : {name}");
    outln!("created  : {}", meta.created);
    outln!("policy   : {}", meta.access_control);
    outln!("kind     : {}", store.kind_of(name).map_or("unknown".into(), |k| k.to_string()));
    for line in store.recipients_of(name)? {
        outln!("recipient: {line}");
    }
    match meta.strongbox_entry {
        Some(entry) => outln!("strongbox: {entry}"),
        None => outln!("strongbox: (no recovery identity!)"),
    }
    outln!("verified : {}", meta.recovery_verified.as_deref().unwrap_or("never"));
    Ok(())
}

pub fn keys_default(store: &Keystore, name: &str) -> Result<()> {
    if !store.key_exists(name) {
        return Err(CliError::NoKey(format!("key {name:?} does not exist")));
    }
    store.set_default(name)?;
    outln!("default key is now {name:?}");
    Ok(())
}

pub fn keys_forget(store: &Keystore, name: &str, yes: bool) -> Result<()> {
    if !store.key_exists(name) {
        return Err(CliError::NoKey(format!("key {name:?} does not exist")));
    }
    let _rotation = crate::rotate::may_forget(store, name)?;
    // Read before the key goes: what its files open with afterwards.
    let recovery = store.recovery_recipient_of(name).ok().flatten().is_some();
    let known = recovery || store.load_meta(name).is_some();
    let again = match crate::rotate::replaced_by(store, name) {
        Some(key) => format!("ai-env keys restore {key} --rekey DIR"),
        None => format!("ai-env keys restore {name} --rekey DIR"),
    };
    if !yes {
        let after = if recovery {
            "files encrypted to it become openable ONLY via their recovery identity"
        } else if known {
            "it has NO recovery identity: NOTHING will open the files encrypted to it (decrypt \
             them first: ai-env decrypt)"
        } else {
            "its meta.toml does not tell whether it has a recovery identity: without one NOTHING \
             will open the files encrypted to it"
        };
        bail!(
            "`keys forget` deletes the local handle for {name:?}. The enclave key itself \
             cannot be deleted (CryptoKit SE keys are unenumerable) — it is orphaned \
             forever, and {after}. Re-run with --yes to confirm"
        );
    }
    // Renamed first: a run stopped while it deletes leaves no half of a key.
    let gone = store.key_dir(".forgotten");
    let delete = || {
        fs::remove_dir_all(&gone)
            .map_err(|e| CliError::Msg(format!("cannot delete {}: {e}", gone.display())))
    };
    if gone.exists() {
        delete()?;
    }
    fs::create_dir(&gone)?;
    fs::rename(store.key_dir(name), gone.join(name))?;
    delete()?;
    if store.default_key().as_deref() == Some(name) {
        let _ = fs::remove_file(store.root().join("default"));
    }
    if recovery {
        outln!(
            "forgot key {name:?} (recovery identity in Strongbox still opens its files; \
             make them open with Touch ID again later with: {again})"
        );
    } else if known {
        outln!("forgot key {name:?} (it had no recovery identity: nothing opens its files now)");
    } else {
        outln!(
            "forgot key {name:?} (its files open only with its recovery identity, if it had one: \
             {again})"
        );
    }
    Ok(())
}

// ---- rekey ------------------------------------------------------------------

/// Why a sweep leaves `cont` as it is, `None` when it fits: its plaintext,
/// measured without opening it, is more than a file sealed to `key` holds
/// (the key is post-quantum now, or has more recipients).
fn too_large(store: &Keystore, key: &str, cont: &container::Container) -> Result<Option<String>> {
    let limit = container::max_plaintext(&store.recipients_of(key)?);
    let bytes = container::plaintext_len(&cont.data).filter(|n| *n > limit);
    Ok(bytes.map(|n| {
        format!(
            "it holds {n} bytes, and a file sealed to key {key:?} holds at most {limit}: it \
             stays sealed as it is until you split it"
        )
    }))
}

/// `path`, still with the text `listed`, gets `ciphertext` as its payload; its
/// notes, comments and permissions stay. `false`, and nothing is written, when
/// it was changed since: sealing takes a moment (a Touch ID more), in which an
/// editor may save.
fn replace_payload(path: &Path, listed: &str, ciphertext: &[u8]) -> Result<bool> {
    let text = container::with_ciphertext(listed, ciphertext)?;
    if !unchanged(path, listed) {
        return Ok(false);
    }
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    write_atomic_as(path, text.as_bytes(), mode)?;
    Ok(true)
}

fn unchanged(path: &Path, listed: &str) -> bool {
    fs::read_to_string(path).is_ok_and(|now| now == listed)
}

const CHANGED: &str = "it was changed since it was listed, so it is left as it is";

fn is_folder(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        bail!("{}: not a readable directory", dir.display());
    }
    Ok(())
}

pub fn rekey(store: &Keystore, age: &AgeTool, dir: &Path, dry_run: bool, yes: bool) -> Result<()> {
    is_folder(dir)?;
    rekey_filtered(store, age, dir, dry_run, yes, None)
}

/// The rekey sweep, optionally restricted to files that resolve to one key
/// (used by `keys add-recipient --rekey`).
fn rekey_filtered(
    store: &Keystore,
    age: &AgeTool,
    dir: &Path,
    dry_run: bool,
    yes: bool,
    key_filter: Option<&str>,
) -> Result<()> {
    let (discovered, unseen) = containers_under(&[dir.to_path_buf()]);
    if let Some(line) = unseen_line(&unseen) {
        eprintln!("{line}");
    }
    if discovered.is_empty() {
        outln!("no ai-env containers found under {}", dir.display());
        return Ok(());
    }
    // Resolve every container up front (prompt-free header matching), so the
    // listing, the dry-run, and the >10 --yes gate all describe EXACTLY the
    // files that will be touched — never foreign-key files that would only
    // be skipped anyway.
    let mut targets: Vec<(PathBuf, String, container::Container, String)> = Vec::new();
    let mut skipped = 0usize;
    // Files of a key nothing may be sealed with: they stay, the others go on.
    let mut unsealable = 0usize;
    for Place { path, real } in discovered {
        if let Some(why) = a_link(&path, &real) {
            eprintln!("skipping {} — {why}", path.display());
            skipped += 1;
            continue;
        }
        // A container none of our keys can open (someone else's file, a
        // forgotten key, a corrupt payload) is skipped with a warning — not
        // a reason to abort the rest of the sweep.
        let (text, cont) = match load_text(&path) {
            Ok(read) => read,
            Err(e) => {
                eprintln!("skipping {} — {e}", path.display());
                skipped += 1;
                continue;
            }
        };
        let key = match select::resolve_for_decrypt(store, None, &cont) {
            Ok(key) => key,
            Err(e) => {
                eprintln!("skipping {} — {e}", path.display());
                skipped += 1;
                continue;
            }
        };
        if let Some(only) = key_filter {
            if key != only {
                eprintln!(
                    "skipping {} — belongs to key {key:?}, not {only:?}",
                    path.display()
                );
                skipped += 1;
                continue;
            }
        }
        // Neither a key age seals nothing to nor a file too large for its key
        // is worth a Touch ID.
        if let Err(e) = store.check_own_recipients(&key) {
            eprintln!("skipping {} — {e}", path.display());
            skipped += 1;
            unsealable += 1;
            continue;
        }
        if let Some(why) = too_large(store, &key, &cont)? {
            eprintln!("skipping {} — {why}", path.display());
            skipped += 1;
            continue;
        }
        targets.push((path, text, cont, key));
    }
    let left = || match unsealable {
        0 => Ok(()),
        n => Err(CliError::Msg(format!(
            "{n} file(s) stay as they were: put their key right (see above), then run the same \
             command again"
        ))),
    };
    if targets.is_empty() {
        outln!(
            "nothing to re-encrypt under {} ({skipped} file(s) skipped)",
            dir.display()
        );
        return left();
    }
    for (path, _, _, key) in &targets {
        outln!("{}  (key {key:?})", path.display());
    }
    if dry_run {
        outln!("(dry run: {} file(s) would be re-encrypted)", targets.len());
        return left();
    }
    if let Some(why) = age.plugin_se_too_old() {
        bail!("{why} (nothing was changed)");
    }
    if targets.len() > 10 && !yes {
        bail!(
            "{} files — that is {} Touch ID prompts (the enclave never caches biometry). \
             Re-run with --yes to proceed",
            targets.len(),
            targets.len()
        );
    }
    let total = targets.len();
    let (mut done, mut changed) = (0usize, 0usize);
    for (path, text, cont, key) in &targets {
        let result = (|| -> Result<bool> {
            if !unchanged(path, text) {
                return Ok(false); // before a Touch ID is spent on it
            }
            let plaintext = age.decrypt_to_bytes(&store.identity_path(key), &cont.data)?;
            let ciphertext = age.encrypt(&store.recipients_path(key), &plaintext)?;
            replace_payload(path, text, &ciphertext)
        })();
        match result {
            Ok(true) => {
                eprintln!("re-encrypted {} with key {key:?}", path.display());
                done += 1;
            }
            Ok(false) => {
                eprintln!("FAILED {} — {CHANGED}", path.display());
                changed += 1;
            }
            Err(e) => {
                // Partial completion must be visible: everything re-encrypted so
                // far is fine; re-running the same command finishes the rest.
                eprintln!(
                    "aborted after {done} of {total} file(s) — re-run the same command to \
                     finish the remainder"
                );
                return Err(e);
            }
        }
    }
    if skipped > 0 {
        eprintln!("({skipped} file(s) skipped)");
    }
    left()?;
    if changed > 0 {
        bail!(
            "{changed} file(s) were changed while this ran and are left as they are — run the same \
             command again"
        );
    }
    Ok(())
}

/// Why a sweep leaves a file it came upon by a link of its own. The file itself
/// is in no folder it was given, or it would have come upon that first.
fn a_link(path: &Path, real: &Path) -> Option<String> {
    let folder = real.parent().unwrap_or(real).display();
    path.is_symlink().then(|| {
        format!(
            "a link to {}, outside the folder given: to re-encrypt it, give {folder}",
            real.display()
        )
    })
}

/// What a walk came upon.
pub(crate) struct Place {
    pub path: PathBuf,
    /// The file itself, when `path` leads to it through a link.
    pub real: PathBuf,
}

/// Every container under `dirs`, however deep and each file once, and the
/// folders and files that are missing, damaged or not readable.
pub(crate) fn containers_under(dirs: &[PathBuf]) -> (Vec<Place>, Vec<Place>) {
    let (mut found, mut unseen) = (Vec::new(), Vec::new());
    let mut todo: Vec<Place> = Vec::new();
    for dir in dirs.iter().rev() {
        match dir.canonicalize() {
            Ok(real) if real.is_dir() => todo.push(Place { path: dir.clone(), real }),
            _ => unseen.push(Place { path: dir.clone(), real: dir.clone() }),
        }
    }
    // Followed last: a place itself is seen before a link to it.
    let mut links: VecDeque<PathBuf> = VecDeque::new();
    // Links can lead to one place twice, and in a circle.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    loop {
        let place = match todo.pop() {
            Some(place) => place,
            None => {
                let Some(path) = links.pop_front() else { break };
                match path.canonicalize() {
                    Ok(real) => Place { path, real },
                    // It leads nowhere.
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(_) => {
                        let real = fs::read_link(&path).unwrap_or_default();
                        unseen.push(Place { path, real });
                        continue;
                    }
                }
            }
        };
        if !seen.insert(place.real.clone()) {
            continue;
        }
        let kind = match fs::metadata(&place.real) {
            Ok(kind) => kind,
            Err(e) if e.kind() == ErrorKind::NotFound => continue, // gone meanwhile
            Err(_) => {
                unseen.push(place);
                continue;
            }
        };
        if kind.is_dir() {
            let entries: std::io::Result<Vec<_>> =
                fs::read_dir(&place.path).and_then(Iterator::collect);
            let Ok(entries) = entries else {
                unseen.push(place);
                continue;
            };
            for entry in entries {
                let (name, path) = (entry.file_name(), entry.path());
                let left_out = [".git", "target", "node_modules", ".svelte-kit"];
                if left_out.iter().any(|n| name.to_str() == Some(*n)) && path.is_dir() {
                    continue;
                }
                if entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
                    links.push_back(path);
                } else {
                    todo.push(Place { path, real: place.real.join(name) });
                }
            }
        } else if kind.is_file() && kind.len() < 256 * 1024 {
            match fs::read_to_string(&place.real) {
                Ok(text) if container::detect(&text) => found.push(place),
                Ok(text) if container::damaged(&text) => unseen.push(place),
                Ok(_) => {}
                // Not a text, or gone meanwhile.
                Err(e) if matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::NotFound) => {}
                Err(_) => unseen.push(place),
            }
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    unseen.sort_by(|a, b| a.path.cmp(&b.path));
    (found, unseen)
}

pub(crate) fn unseen_line(unseen: &[Place]) -> Option<String> {
    let first = unseen.first()?;
    Some(format!(
        "not looked at: {} place(s) that are missing, damaged or not readable, the first: {}",
        unseen.len(),
        first.path.display()
    ))
}

/// `keys add-recipient`: add a public recipient (server key, teammate) to a
/// named key, so every FUTURE encrypt with this key includes it; `--rekey`
/// re-encrypts existing files too (one Touch ID prompt per file).
pub fn keys_add_recipient(
    store: &Keystore,
    age: &AgeTool,
    name: &str,
    recipient: &str,
    label: Option<&str>,
    rekey_dir: Option<&Path>,
    yes: bool,
) -> Result<()> {
    if !store.key_exists(name) {
        return Err(CliError::NoKey(format!("key {name:?} does not exist (ai-env keys list)")));
    }
    if let Some(dir) = rekey_dir {
        is_folder(dir)?;
    }
    // The label is interpolated into a recipients.txt comment — a newline in
    // it would inject arbitrary (live) recipient lines.
    if label.is_some_and(|l| l.chars().any(char::is_control)) {
        return Err(CliError::Usage(
            "--label must be a single line without control characters".into(),
        ));
    }
    let trimmed = recipient.trim();

    // THE guard this command exists for: a mispasted PRIVATE identity must
    // never land in a world-readable recipients.txt.
    if trimmed.to_ascii_uppercase().contains("AGE-SECRET-KEY") {
        bail!(
            "that is a PRIVATE identity — a recipient is the public `age1…` half \
             (get it with: age-keygen -y). Never store or share the private part; \
             if it was ever exposed, rotate it"
        );
    }
    // Normalize: bech32 is single-case, and age accepts only lowercase in -R
    // files — an appended UPPERCASE line (QR decoders, autocapitalize) would
    // make age reject the whole file and brick every future encrypt.
    let recipient = trimmed.to_ascii_lowercase();
    let decoded = ai_env_age::decode_recipient(&recipient)
        .map_err(|e| CliError::Msg(format!("not a valid age recipient: {e}")))?;
    // Refused before anything is written: age seals no file to a classic and
    // a post-quantum recipient together.
    match (store.kind_of(name), KeyKind::of(&decoded)) {
        (Some(KeyKind::PostQuantum), KeyKind::Classic) => bail!(
            "that is a classic recipient, and key {name:?} is post-quantum: age seals no file to \
             both kinds, as breaking the classic one would open it. Ask the other person for a \
             post-quantum one: age1pq1… (age 1.4.0's age-keygen makes such an identity, \
             age-keygen -y prints its recipient) or, from their ai-env, age1tagpq1… (ai-env keys \
             show NAME) — key {name:?} is unchanged"
        ),
        (Some(KeyKind::Classic), KeyKind::PostQuantum) => bail!(
            "that is a post-quantum recipient, and key {name:?} is classic: age seals no file to \
             both kinds. Make the key post-quantum first (ai-env keys rotate {name} --rekey DIR), \
             or ask for a classic recipient (age1tag1…, age1se1… or age1…) — key {name:?} is \
             unchanged"
        ),
        _ => {}
    }

    let path = store.recipients_path(name);
    let existing = fs::read_to_string(&path)
        .map_err(|e| CliError::Msg(format!("cannot read {}: {e}", path.display())))?;
    if existing.lines().any(|l| l.trim().to_ascii_lowercase() == recipient) {
        outln!("{} is already a recipient of key {name:?} — nothing to do", shown(&recipient));
    } else {
        let mut updated = existing.clone();
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&format!(
            "# added {}: {}\n{recipient}\n",
            crate::ceremony::today_string(),
            label.unwrap_or("additional recipient"),
        ));
        write_atomic(&path, updated.as_bytes())?;
        // age itself must accept the updated file — roll back if not, so
        // recipients.txt can never be committed in a state that breaks every
        // future encrypt with this key. (Prompt-free: encryption never asks.)
        if let Err(e) = age.encrypt(&path, b"ai-env add-recipient probe") {
            let _ = write_atomic(&path, existing.as_bytes());
            bail!("age rejected the updated recipients file ({e}) — change rolled back");
        }
        outln!("added recipient to key {name:?}: {}", shown(&recipient));

        // A tag recipient that IS another local key's enclave key changes
        // resolution for new files (Ambiguous → -k required); warn precisely.
        let mut collides_with: Option<String> = None;
        if let Some(point) = decoded.p256_point() {
            for (other, _) in store.keys() {
                if other != name
                    && store.tag_recipient_of(&other)?.and_then(|r| r.p256_point()) == Some(point)
                {
                    collides_with = Some(other);
                    break;
                }
            }
        }
        if let Some(other) = collides_with {
            outln!(
                "WARNING: this is key {other:?}'s Secure Enclave recipient — files encrypted \
                 with {name:?} from now on will match BOTH keys, and show/decrypt will need \
                 -k to disambiguate"
            );
        } else if matches!(decoded, Recipient::Tag(_) | Recipient::Se(_) | Recipient::TagPq(_)) {
            outln!(
                "note: a tagged (Secure Enclave) recipient — it decrypts on the OTHER party's \
                 hardware and does not affect this keystore's key resolution"
            );
        }
    }
    // Reached on the already-present path too: re-running with --rekey after
    // an earlier add without it must still sweep.
    match rekey_dir {
        Some(dir) => {
            outln!("re-encrypting existing files under {} …", dir.display());
            rekey_filtered(store, age, dir, false, yes, Some(name))?;
        }
        None => outln!(
            "NEW files encrypted with {name:?} include this recipient; existing files gain \
             it only after re-encryption: ai-env keys add-recipient … --rekey DIR, or ai-env rekey"
        ),
    }
    Ok(())
}

/// `keys restore --rekey DIR`: re-encrypt every container the pasted recovery
/// identity opens to `key_name`'s current recipients. Software-only decrypt —
/// ZERO Touch ID prompts; the identity travels through a pipe, never disk.
/// Files too large for the key are named first and left as they are. Files the
/// identity cannot open are skipped with the REAL error (an infrastructure
/// failure must not masquerade as "someone else's file"); per-file
/// encrypt/write failures do not abort the rest of the sweep. A file that
/// another key here opens is that key's, whatever the identity opens, and is
/// skipped; only one of the key that `key_name` replaces is taken over.
///
/// `only`: the files that were shown and confirmed ([`opened_by`]). Another one
/// that the identity opens by now stays as it is.
pub fn restore_rekey_sweep(
    store: &Keystore,
    age: &AgeTool,
    dir: &Path,
    identity: &Zeroizing<String>,
    key_name: &str,
    only: Option<&[PathBuf]>,
) -> Result<Sweep> {
    let recipients = store.recipients_path(key_name);
    let mut sweep = Sweep::default();
    let (found, unseen) = containers_under(&[dir.to_path_buf()]);
    if let Some(line) = unseen_line(&unseen) {
        eprintln!("{line}");
    }
    let targets = sweepable(store, found, key_name, |path, why, left| {
        eprintln!("skipping {} — {why}", path.display());
        *match left {
            Left::ALink => &mut sweep.links,
            Left::TooLarge => &mut sweep.too_large,
            Left::NotForIt => &mut sweep.skipped,
        } += 1;
    })?;
    for (path, text, cont) in &targets {
        match age.decrypt_with_identity_string(identity, &cont.data) {
            Ok(_) if only.is_some_and(|files| !files.contains(path)) => {
                eprintln!(
                    "FAILED {} — the pasted identity opens it, and it was not among the files listed",
                    path.display()
                );
                sweep.failed += 1;
            }
            Ok(plaintext) => {
                let written = age
                    .encrypt(&recipients, &plaintext)
                    .and_then(|ciphertext| replace_payload(path, text, &ciphertext));
                match written {
                    Ok(true) => {
                        eprintln!("re-encrypted {} to key {key_name:?}", path.display());
                        sweep.done += 1;
                    }
                    Ok(false) => {
                        eprintln!("FAILED {} — {CHANGED}", path.display());
                        sweep.failed += 1;
                    }
                    Err(e) => {
                        eprintln!("FAILED {} — {e}", path.display());
                        sweep.failed += 1;
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "skipping {} — cannot decrypt with the pasted identity ({e})",
                    path.display()
                );
                sweep.skipped += 1;
            }
        }
    }
    Ok(sweep)
}

/// Those `found` that may become key `key_name`'s, with their text: no key here
/// opens them, but for that one and the key it replaced, and they fit it (when
/// it is there already). `left` is given each other one and why.
fn sweepable(
    store: &Keystore,
    found: Vec<Place>,
    key_name: &str,
    mut left: impl FnMut(&Path, String, Left),
) -> Result<Vec<(PathBuf, String, container::Container)>> {
    let before = crate::rotate::predecessor(store, key_name);
    let mut targets = Vec::new();
    for Place { path, real } in found {
        if let Some(why) = a_link(&path, &real) {
            left(&path, why, Left::ALink);
            continue;
        }
        let read = load_text(&path)
            .and_then(|(text, cont)| Ok((select::keys_of_file(store, &cont)?, text, cont)));
        let (mut owners, text, cont) = match read {
            Ok(read) => read,
            Err(e) => {
                left(&path, e.to_string(), Left::NotForIt);
                continue;
            }
        };
        owners.retain(|key| key != key_name && Some(key) != before.as_ref());
        let large =
            if store.key_exists(key_name) { too_large(store, key_name, &cont)? } else { None };
        if !owners.is_empty() {
            let owners: Vec<String> = owners.iter().map(|k| format!("{k:?}")).collect();
            left(
                &path,
                format!("belongs to key {}, not {key_name:?}", owners.join(" and ")),
                Left::NotForIt,
            );
        } else if let Some(why) = large {
            left(&path, why, Left::TooLarge);
        } else {
            targets.push((path, text, cont));
        }
    }
    Ok(targets)
}

/// The files under `dir` that [`restore_rekey_sweep`] would take for `key_name`
/// with `identity`. The key need not be there yet.
pub fn opened_by(
    store: &Keystore,
    age: &AgeTool,
    dir: &Path,
    identity: &Zeroizing<String>,
    key_name: &str,
) -> Result<Vec<PathBuf>> {
    let (found, _) = containers_under(&[dir.to_path_buf()]);
    let targets = sweepable(store, found, key_name, |_, _, _| ())?;
    Ok(targets
        .into_iter()
        .filter(|(_, _, cont)| age.decrypt_with_identity_string(identity, &cont.data).is_ok())
        .map(|(path, _, _)| path)
        .collect())
}

/// Why a sweep left a container.
enum Left {
    ALink,
    TooLarge,
    NotForIt,
}

/// What [`restore_rekey_sweep`] did with the containers it found; the caller
/// reports it.
#[derive(Debug, Default)]
pub struct Sweep {
    pub done: usize,
    pub skipped: usize,
    pub too_large: usize,
    pub links: usize,
    pub failed: usize,
}

// ---- verify-recovery --------------------------------------------------------

pub fn verify_recovery(store: &Keystore, age: &AgeTool, name: &str) -> Result<()> {
    let mut meta = store
        .load_meta(name)
        .ok_or_else(|| CliError::NoKey(format!("key {name:?} does not exist")))?;
    let expected = meta.recovery_recipient.clone().ok_or_else(|| {
        CliError::Msg(format!("key {name:?} was created with --no-recovery — nothing to verify"))
    })?;
    store.check_own_recipients(name)?;

    let mut pasted = crate::ceremony::read_secret_from_tty(&format!(
        "Paste the recovery identity for {name:?} from Strongbox (or the paper sheet): "
    ))?;
    crate::ceremony::trim_in_place(&mut pasted);
    let derived = age.identity_to_recipient(&pasted)?;
    if derived != expected {
        bail!(
            "that identity derives recipient {}, but key {name:?} expects {} \
             — WRONG RECOVERY KEY. Find the right Strongbox entry NOW, while the enclave still \
             works, and keep this one: files sealed to an earlier pair of the key open only with it",
            shown(&derived),
            shown(&expected)
        );
    }
    // Full round trip: encrypt a probe to the key's recipients, decrypt with
    // the pasted identity only (no enclave involved — this is the drill).
    let probe = b"ai-env recovery drill";
    let ct = age.encrypt(&store.recipients_path(name), probe)?;
    let pt = age.decrypt_with_identity_string(&pasted, &ct)?;
    if &**pt != probe {
        bail!("round-trip failed — recovery identity did not decrypt the probe");
    }
    meta.recovery_verified = Some(crate::ceremony::today_string());
    store.save_meta(name, &meta)?;
    outln!("recovery identity for {name:?} VERIFIED — next drill due in ~90 days");
    Ok(())
}

// ---- doctor -----------------------------------------------------------------

/// Doctor row tag — the four-character bracket shown before a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    Ok,
    No,
    Skip,
    Warn,
}

impl Tag {
    #[must_use]
    pub fn bracket(self) -> &'static str {
        match self {
            Tag::Ok => "[ok ]",
            Tag::No => "[NO ]",
            Tag::Skip => "[-  ]",
            Tag::Warn => "[!! ]",
        }
    }

    #[must_use]
    pub fn json_name(self) -> &'static str {
        match self {
            Tag::Ok => "ok",
            Tag::No => "no",
            Tag::Skip => "skip",
            Tag::Warn => "warn",
        }
    }
}

/// One line of doctor output: a tagged row or a bare informational line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorLine {
    Row { tag: Tag, text: String },
    Plain(String),
}

impl DoctorLine {
    pub fn row(tag: Tag, text: impl Into<String>) -> Self {
        DoctorLine::Row { tag, text: text.into() }
    }

    pub fn plain(text: impl Into<String>) -> Self {
        DoctorLine::Plain(text.into())
    }

    #[must_use]
    pub fn is_no(&self) -> bool {
        matches!(self, DoctorLine::Row { tag: Tag::No, .. })
    }
}

/// The classic checks (age, the plugin, the stanza types they write, the GUI
/// session, the keystore and the current directory's `.env`) as rows. Row
/// text is byte-identical to the historical `ai-env doctor` output, plus the
/// stanza-types row ([`stanza_types_row`]) and what stands in the way of
/// post-quantum keys: an age or a plugin too old for them, this macOS, a
/// classic key, a rotation not finished; the bridge feature appends its own rows.
pub fn doctor_lines(store: &Keystore, file: &Path) -> Result<Vec<DoctorLine>> {
    let mut lines = Vec::new();
    match AgeTool::probe() {
        Ok(age) => {
            let (a, b, c) = age.version;
            lines.push(DoctorLine::row(Tag::Ok, format!("age v{a}.{b}.{c}")));
            let plugin = age.plugin_se_available();
            lines.push(if !plugin {
                DoctorLine::row(
                    Tag::No,
                    "age-plugin-se  <- brew install age-plugin-se (needed for keygen/decrypt)",
                )
            } else if let Some(why) = age.plugin_se_fault() {
                DoctorLine::row(Tag::No, format!("age-plugin-se  <- {why}"))
            } else {
                DoctorLine::row(Tag::Ok, "age-plugin-se")
            });
            lines.push(stanza_types_row(age.version, plugin, age.plugin_se_version()));
        }
        Err(e) => lines.push(DoctorLine::row(Tag::No, format!("age: {e}"))),
    }
    if let Some(why) = crate::age_cmd::macos_fault() {
        lines.push(DoctorLine::row(
            Tag::Warn,
            format!(
                "{why}  <- ai-env keygen waits for it; the keys you have keep working with \
                 age-plugin-se 0.3.0 or newer"
            ),
        ));
    }
    let gui = Path::new("/dev/tty").exists()
        && std::process::Command::new("launchctl")
            .arg("managername")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "Aqua")
            .unwrap_or(false);
    lines.push(DoctorLine::row(
        if gui { Tag::Ok } else { Tag::No },
        format!(
            "GUI session (Touch ID prompts need one){}",
            if gui { "" } else { "  <- decryption will fail over SSH" }
        ),
    ));
    lines.push(DoctorLine::plain(format!("keystore: {}", store.root().display())));
    let keys = store.keys();
    if keys.is_empty() {
        lines.push(DoctorLine::row(Tag::No, "no keys — run: ai-env keygen NAME"));
    }
    for (name, meta) in &keys {
        // Not `ok`, whatever its recovery says.
        if let Err(e) = store.check_own_recipients(name) {
            lines.push(DoctorLine::row(Tag::No, format!("key {name}: {e}")));
            continue;
        }
        let recovery = if meta.recovery_recipient.is_none() {
            "NO RECOVERY"
        } else if meta
            .recovery_verified
            .as_deref()
            .and_then(days_since)
            .map(|d| d > 90)
            .unwrap_or(true)
        {
            "recovery verification STALE (>90d)"
        } else {
            "ok"
        };
        lines.push(DoctorLine::row(Tag::Ok, format!("key {name:<20} {recovery}")));
        if let Some(note) = crate::rotate::doctor_note(store, name) {
            lines.push(DoctorLine::row(Tag::Warn, note));
        }
    }

    // File-level checks.
    if file.exists() {
        let text = read_file_string(file)?;
        if container::has_marker(&text) {
            lines.push(DoctorLine::row(Tag::Ok, format!("{} is encrypted", file.display())));
            if text.contains('\r') {
                lines.push(DoctorLine::row(
                    Tag::No,
                    format!(
                        "{} contains CR characters — a CRLF checkout will corrupt the base64",
                        file.display()
                    ),
                ));
            }
        } else {
            lines.push(DoctorLine::row(
                Tag::No,
                format!("{} is PLAINTEXT — run: ai-env encrypt", file.display()),
            ));
        }
        if let Some(ctx) = git::inspect(file) {
            if ctx.file_ignored {
                lines.push(DoctorLine::row(
                    Tag::Skip,
                    format!(
                        "{} is gitignored — the encrypted file is safe to commit and \
                         committing it is its backup",
                        file.display()
                    ),
                ));
            }
            lines.push(DoctorLine::row(
                if ctx.hook_installed { Tag::Ok } else { Tag::Skip },
                "pre-commit guard against plaintext .env commits",
            ));
            // Plaintext siblings.
            if let Some(parent) = file.parent() {
                if let Ok(entries) = fs::read_dir(if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                }) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let looks_env = name.starts_with(".env") || name.ends_with(".env");
                        let backupish = name.ends_with(".backup")
                            || name.ends_with(".bak")
                            || name.ends_with(".old")
                            || name.ends_with(".orig");
                        if looks_env || (backupish && name.contains("env")) {
                            if let Ok(t) = fs::read_to_string(entry.path()) {
                                if !container::has_marker(&t) && entry.path() != *file {
                                    lines.push(DoctorLine::row(
                                        Tag::Warn,
                                        format!(
                                            "plaintext env-like sibling: {name}  <- rotate \
                                             or encrypt it"
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        lines.push(DoctorLine::row(
            Tag::Skip,
            format!("{} does not exist in this directory", file.display()),
        ));
    }
    Ok(lines)
}

/// The installed age and age-plugin-se against the releases ai-env-age's
/// stanza table was last checked with ([`ai_env_age::CHECKED_RELEASES`]). A
/// newer one may write a stanza type this ai-env does not know, for which key
/// selection finds no key: a warning naming the `-k NAME` way round it, never
/// a failure. An installed plugin whose version is unknown (`plugin_version`
/// `None`: its `--version` names none) is said not to be compared; a missing
/// one has its own `[NO ]` row.
#[must_use]
pub fn stanza_types_row(
    age: (u32, u32, u32),
    plugin_installed: bool,
    plugin_version: Option<(u32, u32, u32)>,
) -> DoctorLine {
    let dotted = |(a, b, c): (u32, u32, u32)| format!("{a}.{b}.{c}");
    let (checked_age, checked_plugin) = ai_env_age::CHECKED_RELEASES;
    let mut text = format!(
        "stanza types checked against age {} and age-plugin-se {}",
        dotted(checked_age),
        dotted(checked_plugin)
    );
    let plugin = plugin_version.filter(|_| plugin_installed);
    if plugin_installed && plugin.is_none() {
        text.push_str(" (installed age-plugin-se: version unknown, not compared)");
    }
    let newer: Vec<String> = [("age", Some(age), checked_age), ("age-plugin-se", plugin, checked_plugin)]
        .into_iter()
        .filter_map(|(tool, installed, checked)| {
            installed.filter(|v| *v > checked).map(|v| format!("{tool} {}", dotted(v)))
        })
        .collect();
    if newer.is_empty() {
        return DoctorLine::row(Tag::Ok, text);
    }
    DoctorLine::row(
        Tag::Warn,
        format!(
            "{text}; installed {} {} newer  <- if ai-env finds no key for a file, pass -k NAME",
            newer.join(" and "),
            if newer.len() == 1 { "is" } else { "are" }
        ),
    )
}

/// Print rows in the historical text format under `heading`
/// ([`doctor_report_under`]).
pub fn print_doctor(heading: &str, lines: &[DoctorLine]) -> Result<()> {
    outln!("{heading}");
    for line in lines {
        match line {
            DoctorLine::Row { tag, text } => outln!("  {} {text}", tag.bracket()),
            DoctorLine::Plain(text) => outln!("  {text}"),
        }
    }
    Ok(())
}

/// Machine-readable form: `{"ok":bool,"exit":n,"rows":[{"tag":"ok","text":"…"}]}`
/// (`Plain` lines carry the tag `info`).
#[must_use]
pub fn doctor_json(lines: &[DoctorLine], exit: i32) -> String {
    let mut out = String::from("{\"ok\":");
    out.push_str(if exit == 0 { "true" } else { "false" });
    out.push_str(&format!(",\"exit\":{exit},\"rows\":["));
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let (tag, text) = match line {
            DoctorLine::Row { tag, text } => (tag.json_name(), text.as_str()),
            DoctorLine::Plain(text) => ("info", text.as_str()),
        };
        out.push_str(&format!("{{\"tag\":{},\"text\":{}}}", json_string(tag), json_string(text)));
    }
    out.push_str("]}");
    out
}

/// Exit policy shared by every doctor variant: 5 when a credential source is
/// unavailable, 1 when any row is `[NO ]`, else 0.
#[must_use]
pub fn doctor_exit_code(lines: &[DoctorLine], auth_unavailable: bool) -> i32 {
    if auth_unavailable {
        5
    } else if lines.iter().any(DoctorLine::is_no) {
        1
    } else {
        0
    }
}

/// Emit the report (text or JSON) — every row is printed before a non-zero
/// exit — and turn the exit policy into a result.
pub fn doctor_report(lines: &[DoctorLine], json: bool, auth_unavailable: bool) -> Result<()> {
    doctor_report_under("ai-env doctor", lines, json, auth_unavailable)
}

/// [`doctor_report`] with the text form under `heading` (`ai-env wrapper
/// status` reports doctor's rows too).
pub fn doctor_report_under(heading: &str, lines: &[DoctorLine], json: bool, auth_unavailable: bool) -> Result<()> {
    let exit = doctor_exit_code(lines, auth_unavailable);
    if json {
        outln!("{}", doctor_json(lines, exit));
    } else {
        print_doctor(heading, lines)?;
    }
    match exit {
        0 => Ok(()),
        5 => Err(CliError::AuthUnavailable("credentials unavailable".into())),
        _ => {
            let n = lines.iter().filter(|l| l.is_no()).count();
            Err(CliError::Msg(format!("{n} problem(s) found")))
        }
    }
}

// ---- shared helpers ---------------------------------------------------------

/// Minimal JSON string encoder (escapes quotes, backslashes, control chars).
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn days_since(date: &str) -> Option<i64> {
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    // days-from-civil (Howard Hinnant), mirrored in ceremony::today.
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64
        / 86_400;
    Some(now - days)
}

fn read_file_string(path: &Path) -> Result<String> {
    if path == Path::new("-") {
        let mut stdin = std::io::stdin();
        if stdin.is_terminal() {
            bail!("stdin is a terminal — pass a FILE, or pipe data in");
        }
        let mut buf = String::new();
        stdin.read_to_string(&mut buf)?;
        return Ok(buf);
    }
    fs::read_to_string(path).map_err(|e| {
        CliError::Msg(format!("cannot read {}: {e}", path.display()))
    })
}

fn write_stdout(data: &[u8]) -> Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(data)?;
    out.flush()?;
    Ok(())
}

/// Write a decrypted plaintext file, enforcing 0600 and refusing to follow a
/// symlink at the target path. (Carried verbatim from menv v1, including its
/// review fixes: chmod on pre-existing files + O_NOFOLLOW.)
fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        opts.custom_flags(0x0100); // O_NOFOLLOW
        #[cfg(target_os = "linux")]
        opts.custom_flags(0x2_0000); // O_NOFOLLOW
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.raw_os_error() == Some(62) || e.raw_os_error() == Some(40) {
            CliError::Msg(format!("refusing to write {} — it is a symlink", path.display()))
        } else {
            CliError::Msg(format!("cannot write {}: {e}", path.display()))
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data)?;
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{doctor_exit_code, doctor_json, doctor_report, json_string, run_child, stanza_annotation, stanza_types_row, DoctorLine, Tag, RUNNER_MARKER};
    use ai_env_age::StanzaKind;
    use crate::errors::CliError;
    use crate::temp_values::{aws_key_id, aws_secret};

    fn ok(text: &str) -> DoctorLine {
        DoctorLine::row(Tag::Ok, text)
    }

    fn no(text: &str) -> DoctorLine {
        DoctorLine::row(Tag::No, text)
    }

    // ---- run's child ------------------------------------------------------

    /// `(name, value)` of every variable `cmd` sets (`Some`) or removes (`None`).
    fn child_envs(vars: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
        let vars: Vec<(String, String)> = vars.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect();
        let cmd = run_child("printenv", &["PATH".to_string()], &vars);
        assert_eq!(cmd.get_program(), "printenv");
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["PATH"], "the command's own arguments only");
        cmd.get_envs().map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned()))).collect()
    }

    /// S8 operators: a container that sets an AWS key replaces the key `ai-env
    /// as` left in the environment, so the child loses the marker naming that
    /// key; any other container leaves the marker alone, and a marker the
    /// container sets itself never reaches the child.
    #[test]
    fn the_run_child_drops_the_runner_marker_only_when_the_container_sets_a_key() {
        assert_eq!(RUNNER_MARKER, "AI_ENV_BRIDGE_AS");
        let (key_id, secret) = (aws_key_id(), aws_secret());
        let keyed = child_envs(&[("AWS_ACCESS_KEY_ID", &key_id), ("AWS_SECRET_ACCESS_KEY", &secret)]);
        assert!(keyed.contains(&(RUNNER_MARKER.to_string(), None)), "the marker is removed: {keyed:?}");
        assert!(keyed.contains(&("AWS_ACCESS_KEY_ID".to_string(), Some(key_id.clone()))), "{keyed:?}");
        let plain = child_envs(&[("DATABASE_URL", "postgres://localhost/test"), ("AWS_REGION", "eu-central-1")]);
        assert!(plain.iter().all(|(k, _)| k != RUNNER_MARKER), "inherited as it is: {plain:?}");
        let secret_only = child_envs(&[("AWS_SECRET_ACCESS_KEY", &secret)]);
        assert!(secret_only.iter().all(|(k, _)| k != RUNNER_MARKER), "only the key id names a key: {secret_only:?}");
        // A container that sets the marker itself: its value never reaches the child; with a key the marker is
        // removed, without one the inherited marker (if any) stays as it is.
        let both = child_envs(&[(RUNNER_MARKER, "ops:9002"), ("AWS_ACCESS_KEY_ID", &key_id)]);
        assert!(both.contains(&(RUNNER_MARKER.to_string(), None)), "{both:?}");
        assert!(!both.iter().any(|(k, v)| k == RUNNER_MARKER && v.is_some()), "{both:?}");
        let marker_only = child_envs(&[(RUNNER_MARKER, "root"), ("DATABASE_URL", "postgres://localhost/test")]);
        assert!(marker_only.iter().all(|(k, _)| k != RUNNER_MARKER), "the container's own marker is skipped, the inherited one untouched: {marker_only:?}");
        assert!(marker_only.contains(&("DATABASE_URL".to_string(), Some("postgres://localhost/test".to_string()))), "{marker_only:?}");
        for envs in [&keyed, &plain, &secret_only, &marker_only] {
            for name in crate::container::CONTAINER_VARS {
                assert!(envs.contains(&(name.to_string(), None)), "{name} is removed as before: {envs:?}");
            }
        }
    }

    // ---- doctor_exit_code -------------------------------------------------

    #[test]
    fn exit_is_zero_without_no_rows_and_with_auth() {
        assert_eq!(doctor_exit_code(&[], false), 0);
        let lines = [ok("age v1.3.2"), DoctorLine::plain("keystore: /k"), ok("key x  ok")];
        assert_eq!(doctor_exit_code(&lines, false), 0);
    }

    #[test]
    fn exit_is_one_on_any_no_row() {
        assert_eq!(doctor_exit_code(&[no("age-plugin-se")], false), 1);
        let lines = [ok("age v1.3.2"), DoctorLine::plain("keystore: /k"), no(".env is PLAINTEXT"), ok("k")];
        assert_eq!(doctor_exit_code(&lines, false), 1);
        // Several problems still map to the single generic code.
        assert_eq!(doctor_exit_code(&[no("a"), no("b"), no("c")], false), 1);
    }

    #[test]
    fn exit_is_five_when_auth_unavailable() {
        assert_eq!(doctor_exit_code(&[], true), 5);
        assert_eq!(doctor_exit_code(&[ok("all good")], true), 5);
    }

    #[test]
    fn auth_unavailable_takes_precedence_over_no_rows() {
        assert_eq!(doctor_exit_code(&[no("x"), ok("y")], true), 5);
    }

    #[test]
    fn warn_skip_and_plain_never_change_the_exit() {
        let soft = [
            DoctorLine::row(Tag::Warn, "plaintext env-like sibling: .env.bak"),
            DoctorLine::row(Tag::Skip, ".env does not exist in this directory"),
            DoctorLine::plain("keystore: /k"),
        ];
        assert_eq!(doctor_exit_code(&soft, false), 0);
        let mut with_no = soft.to_vec();
        with_no.push(no("age: missing"));
        assert_eq!(doctor_exit_code(&with_no, false), 1);
        assert_eq!(doctor_exit_code(&soft, true), 5);
    }

    // ---- doctor_json --------------------------------------------------------

    #[test]
    fn json_shape_is_exact_for_a_single_row() {
        assert_eq!(doctor_json(&[ok("a")], 0), r#"{"ok":true,"exit":0,"rows":[{"tag":"ok","text":"a"}]}"#);
        assert_eq!(doctor_json(&[], 5), r#"{"ok":false,"exit":5,"rows":[]}"#);
    }

    #[test]
    fn json_carries_every_tag_and_plain_lines_as_info() {
        let lines = [
            ok("age v1.3.2"),
            no("age-plugin-se  <- brew install age-plugin-se"),
            DoctorLine::row(Tag::Skip, "pre-commit guard"),
            DoctorLine::row(Tag::Warn, "plaintext sibling"),
            DoctorLine::plain("keystore: /Users/x/.ai-env"),
        ];
        let text = doctor_json(&lines, 1);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert_eq!(v["ok"], serde_json::Value::Bool(false));
        assert_eq!(v["exit"], serde_json::json!(1));
        let rows = v["rows"].as_array().expect("rows is an array");
        assert_eq!(rows.len(), lines.len());
        let tags: Vec<&str> = rows.iter().map(|r| r["tag"].as_str().unwrap()).collect();
        assert_eq!(tags, ["ok", "no", "skip", "warn", "info"]);
        assert_eq!(rows[1]["text"], "age-plugin-se  <- brew install age-plugin-se");
        assert_eq!(rows[4]["text"], "keystore: /Users/x/.ai-env");
        for row in rows {
            assert_eq!(row.as_object().unwrap().len(), 2, "rows carry exactly tag and text: {row}");
        }
    }

    #[test]
    fn json_ok_mirrors_exit_zero_only() {
        for exit in [0, 1, 5] {
            let v: serde_json::Value = serde_json::from_str(&doctor_json(&[ok("x")], exit)).unwrap();
            assert_eq!(v["ok"].as_bool(), Some(exit == 0), "exit {exit}");
            assert_eq!(v["exit"].as_i64(), Some(i64::from(exit)));
        }
    }

    #[test]
    fn json_row_text_is_escaped() {
        let lines = [ok("path \"C:\\x\"\tdone\n"), DoctorLine::plain("é — ✓")];
        let text = doctor_json(&lines, 0);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert_eq!(v["rows"][0]["text"], "path \"C:\\x\"\tdone\n");
        assert_eq!(v["rows"][1]["text"], "é — ✓");
    }

    // ---- json_string --------------------------------------------------------

    #[test]
    fn json_string_escapes_the_named_characters() {
        assert_eq!(json_string(""), r#""""#);
        assert_eq!(json_string("plain"), r#""plain""#);
        assert_eq!(json_string("say \"hi\""), r#""say \"hi\"""#);
        assert_eq!(json_string("a\\b"), r#""a\\b""#);
        assert_eq!(json_string("l1\nl2"), r#""l1\nl2""#);
        assert_eq!(json_string("a\tb"), r#""a\tb""#);
        assert_eq!(json_string("a\rb"), r#""a\rb""#);
    }

    #[test]
    fn json_string_uses_u00xx_for_other_control_chars() {
        assert_eq!(json_string("\u{0}"), r#""\u0000""#);
        assert_eq!(json_string("\u{1}x\u{1f}"), r#""\u0001x\u001f""#);
        assert_eq!(json_string("\u{8}\u{c}"), r#""\u0008\u000c""#);
        assert_eq!(json_string("\u{1b}[0m"), r#""\u001b[0m""#);
    }

    #[test]
    fn json_string_passes_non_ascii_through() {
        assert_eq!(json_string("é — ✓ 日本 🙂"), "\"é — ✓ 日本 🙂\"");
        // DEL and the space are not control characters in JSON's sense.
        assert_eq!(json_string("a\u{7f} b"), "\"a\u{7f} b\"");
    }

    #[test]
    fn json_string_round_trips_through_serde_json() {
        let samples = [
            "",
            "plain",
            "quote\" backslash\\ slash/",
            "tab\t nl\n cr\r",
            "\u{0}\u{1}\u{1f}\u{7f}",
            "é — ✓ 日本 🙂",
            "\u{2028}\u{2029}",
            "<- brew install age-plugin-se (needed for keygen/decrypt)",
        ];
        for s in samples {
            let encoded = json_string(s);
            let decoded: String = serde_json::from_str(&encoded).unwrap_or_else(|e| panic!("{e}: {encoded}"));
            assert_eq!(decoded, s, "{encoded}");
        }
    }

    // ---- doctor_report ------------------------------------------------------

    #[test]
    fn report_is_ok_on_exit_zero() {
        let lines = [ok("age v1.3.2"), DoctorLine::plain("keystore: /k"), DoctorLine::row(Tag::Warn, "w")];
        assert!(doctor_report(&lines, false, false).is_ok());
        assert!(doctor_report(&lines, true, false).is_ok());
        assert!(doctor_report(&[], true, false).is_ok());
    }

    #[test]
    fn report_is_msg_error_counting_no_rows_on_exit_one() {
        let lines = [ok("a"), no("b"), DoctorLine::row(Tag::Skip, "c"), no("d")];
        for json in [false, true] {
            match doctor_report(&lines, json, false) {
                Err(CliError::Msg(m)) => assert_eq!(m, "2 problem(s) found"),
                other => panic!("expected CliError::Msg (exit 1), got {other:?}"),
            }
        }
        match doctor_report(&[no("only")], false, false) {
            Err(e) => assert_eq!(e.exit_code(), 1),
            Ok(()) => panic!("a [NO ] row must not report Ok"),
        }
    }

    #[test]
    fn report_is_auth_unavailable_on_exit_five() {
        for json in [false, true] {
            let e = doctor_report(&[ok("a")], json, true).expect_err("auth unavailable must fail");
            assert!(matches!(e, CliError::AuthUnavailable(_)), "{e:?}");
            assert_eq!(e.exit_code(), 5);
        }
        // Precedence: 5 even when [NO ] rows are present too.
        let e = doctor_report(&[no("a"), no("b")], false, true).expect_err("must fail");
        assert!(matches!(e, CliError::AuthUnavailable(_)), "{e:?}");
    }

    // ---- C1: stanza types ---------------------------------------------------

    /// `info`'s annotations: age 1.4.0's `p256tagv2` reads as `p256tag` does,
    /// the post-quantum kinds as the classic ones and say what they are, and
    /// age's SSH kinds are SSH keys, never one of the keystore's.
    #[test]
    fn stanza_annotations_per_kind() {
        for kind in [StanzaKind::P256Tag, StanzaKind::P256TagV2, StanzaKind::PivP256] {
            assert_eq!(stanza_annotation(kind, Some("k1"), None), "  <- your key \"k1\" (Secure Enclave, Touch ID)");
            assert_eq!(stanza_annotation(kind, None, Some("e")), "  (Secure Enclave — no matching key in this keystore)");
        }
        for kind in [StanzaKind::MlKem768P256Tag, StanzaKind::MlKem768P256TagV2] {
            assert_eq!(stanza_annotation(kind, Some("k1"), None), "  <- your key \"k1\" (post-quantum, Secure Enclave, Touch ID)");
            assert_eq!(stanza_annotation(kind, None, Some("e")), "  (post-quantum, Secure Enclave — no matching key in this keystore)");
        }
        for (kind, unlabeled) in [(StanzaKind::X25519, "  (X25519 — unlabeled by design)"), (StanzaKind::MlKem768X25519, "  (post-quantum — unlabeled by design)")] {
            assert_eq!(stanza_annotation(kind, None, Some("ai-env: k1 recovery")), "  <- presumed recovery key (Strongbox: ai-env: k1 recovery)");
            assert_eq!(stanza_annotation(kind, Some("k1"), None), unlabeled);
        }
        assert_eq!(stanza_annotation(StanzaKind::Scrypt, None, None), "  (passphrase)");
        for kind in [StanzaKind::SshEd25519, StanzaKind::SshRsa] {
            assert_eq!(stanza_annotation(kind, Some("k1"), Some("e")), "  (SSH key)");
        }
        assert_eq!(stanza_annotation(StanzaKind::Other, Some("k1"), Some("e")), "");
    }

    /// The doctor's stanza-types row: ok up to the checked releases (older
    /// ones too: their stanza types are in the table), a warning naming each
    /// newer tool and `-k NAME`, never a failure. An installed plugin of
    /// unknown version is said not to be compared; a missing plugin (its own
    /// `[NO ]` row) is not mentioned, and a version for it is ignored.
    #[test]
    fn stanza_types_row_warns_only_for_a_newer_age_or_plugin() {
        let (age, plugin) = ai_env_age::CHECKED_RELEASES;
        assert_eq!((age, plugin), ((1, 4, 0), (0, 3, 0)), "the releases the stanza table was checked against");
        let checked = "stanza types checked against age 1.4.0 and age-plugin-se 0.3.0";
        // README.md's "Honest limitations" names the same releases: a bump changes both.
        let readme = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md")).unwrap();
        let named = checked.replacen("stanza types checked", "last checked", 1);
        assert!(readme.split_whitespace().collect::<Vec<_>>().join(" ").contains(&named), "README.md must say: {named}");
        let unknown = " (installed age-plugin-se: version unknown, not compared)";
        assert_eq!(stanza_types_row(age, true, Some(plugin)), ok(checked));
        assert_eq!(stanza_types_row((1, 3, 2), true, Some((0, 2, 1))), ok(checked));
        assert_eq!(stanza_types_row(age, true, None), ok(&format!("{checked}{unknown}")));
        assert_eq!(stanza_types_row(age, false, None), ok(checked));
        assert_eq!(stanza_types_row(age, false, Some((0, 9, 0))), ok(checked));
        let warn = |text: String| DoctorLine::row(Tag::Warn, text);
        let hint = "  <- if ai-env finds no key for a file, pass -k NAME";
        assert_eq!(stanza_types_row((1, 4, 1), true, Some(plugin)), warn(format!("{checked}; installed age 1.4.1 is newer{hint}")));
        assert_eq!(stanza_types_row((1, 3, 2), true, Some((0, 4, 0))), warn(format!("{checked}; installed age-plugin-se 0.4.0 is newer{hint}")));
        assert_eq!(
            stanza_types_row((2, 0, 0), true, Some((0, 3, 1))),
            warn(format!("{checked}; installed age 2.0.0 and age-plugin-se 0.3.1 are newer{hint}"))
        );
        assert_eq!(
            stanza_types_row((1, 5, 0), true, None),
            warn(format!("{checked}{unknown}; installed age 1.5.0 is newer{hint}"))
        );
        assert_eq!(stanza_types_row((1, 5, 0), false, None), warn(format!("{checked}; installed age 1.5.0 is newer{hint}")));
        for row in [stanza_types_row((9, 9, 9), true, Some((9, 9, 9))), stanza_types_row((0, 0, 1), true, None), stanza_types_row((9, 9, 9), false, None)] {
            assert!(!row.is_no(), "never a failure: {row:?}");
        }
    }
}
