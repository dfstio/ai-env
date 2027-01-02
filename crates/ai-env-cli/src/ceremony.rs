//! The keygen ceremony — the one moment that decides whether recovery works.
//!
//! 1. check what a new key needs (a free name, an age-plugin-se and a macOS
//!    that make post-quantum keys), then generate the recovery identity with
//!    `age-keygen` into a Zeroizing buffer — never written to disk, displayed
//!    once (step 4). It comes first, so a failure leaves nothing behind;
//! 2. create the key dir 0700 BEFORE the plugin runs (age-plugin-se keygen
//!    into a missing dir prints "Public key: …", exits 0, and writes NOTHING
//!    — the SE key would be permanently unrecoverable);
//! 3. run `age-plugin-se keygen`, then POST-VERIFY the identity file;
//! 4. show the recovery identity; paste-back via /dev/tty (echo off, 3
//!    attempts) proves it was saved;
//! 5. self-test USES THE PASTED STRING (via `age-keygen -y` and a probe
//!    decrypt, each through a pipe) — proving the saved bytes actually
//!    decrypt;
//! 6. atomically commit identity.txt / recipients.txt / meta.toml, and prove
//!    the pair: age seals a probe to all of recipients.txt, and the pasted
//!    identity opens it.
//!
//! Both halves of a new key are post-quantum. `keys restore` from a classic
//! recovery identity makes a classic pair again: age seals no file to a
//! classic and a post-quantum recipient together.
use crate::age_cmd::{effective_path, macos_fault, tool_cmd, AgeTool};
use crate::bail;
use crate::errors::{CliError, Result};
use crate::store::{
    shown, validate_identity_file, validate_key_name, write_atomic, KeyKind, KeyMeta, Keystore,
    PQ_PUBLIC_KEY, PUBLIC_KEY,
};
use ai_env_age::{decode_recipient, Recipient};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use zeroize::Zeroizing;

pub const ACCESS_CONTROLS: [&str; 7] = [
    "none",
    "passcode",
    "any-biometry",
    "any-biometry-and-passcode",
    "any-biometry-or-passcode",
    "current-biometry",
    "current-biometry-and-passcode",
];

pub struct KeygenOpts {
    pub name: String,
    pub access_control: String,
    pub strongbox_entry: Option<String>,
    pub no_recovery: bool,
}

/// Shared validation for keygen and restore, before anything is looked up:
/// the name, the policy and the Strongbox entry.
fn validate_new_key(name: &str, access_control: &str, strongbox_entry: Option<&str>) -> Result<()> {
    validate_key_name(name)?;
    if !ACCESS_CONTROLS.contains(&access_control) {
        bail!(
            "unknown --access-control {:?} (one of: {})",
            access_control,
            ACCESS_CONTROLS.join(", ")
        );
    }
    // The entry name is interpolated into a recipients.txt comment — a
    // newline in it would inject arbitrary (live) recipient lines.
    if strongbox_entry.is_some_and(|e| e.chars().any(char::is_control)) {
        return Err(CliError::Usage(
            "--strongbox-entry must be a single line without control characters".into(),
        ));
    }
    Ok(())
}

/// The Strongbox name of key `name`'s recovery identity when none is asked for.
/// A post-quantum one ends in the last characters of its recipient (`ai-env
/// keys show` prints it): each identity a key ever had keeps an entry of its
/// own, also two made on one day. A classic one, made before those, was saved
/// under the plain name.
#[must_use]
pub fn entry_name(name: &str, recipient: &str) -> String {
    let plain = format!("ai-env: {name} recovery");
    if recovery_kind(recipient) != Some(KeyKind::PostQuantum) {
        return plain;
    }
    let from = recipient.char_indices().rev().nth(7).map_or(0, |(i, _)| i);
    format!("{plain} (…{})", &recipient[from..])
}

/// Shared preflight for keygen and restore, after [`validate_new_key`]:
/// existing-key refusal, plugin discovery, and whether that plugin's keys open
/// what age seals.
fn preflight_new_key(store: &Keystore, age: &AgeTool, name: &str) -> Result<std::path::PathBuf> {
    crate::rotate::name_is_free(store, name)?;
    if store.key_exists(name) {
        if !store.recipients_path(name).is_file() {
            store.check_own_recipients(name)?; // says why, and how to go on
        }
        bail!(
            "key {name:?} already exists — keys are never replaced in place; pick a new name \
             (or `ai-env keys forget {name}` first, which orphans the old enclave key forever)"
        );
    }
    new_key_plugin(age)
}

/// The installed age-plugin-se, when its keys open what age seals.
pub(crate) fn new_key_plugin(age: &AgeTool) -> Result<std::path::PathBuf> {
    let plugin = find_plugin().ok_or_else(|| {
        CliError::AuthUnavailable(
            "age-plugin-se is not installed — run: brew install age-plugin-se".into(),
        )
    })?;
    if let Some(why) = age.plugin_se_fault() {
        bail!("{why} (nothing was created)");
    }
    Ok(plugin)
}

/// The preflight of a post-quantum key alone: this Mac's enclave makes one.
/// `until`: what works until it does.
fn preflight_post_quantum(until: &str) -> Result<()> {
    if let Some(why) = macos_fault() {
        bail!("{why} — update macOS (nothing was created; until then {until})");
    }
    Ok(())
}

/// The recipient of the key age-plugin-se just made: what it printed, held to
/// what its identity file records: a post-quantum key's has a second line, and
/// both are of one P-256 key. `Err`: what is wrong.
fn enclave_recipient(
    identity: &str,
    printed: &str,
    kind: KeyKind,
) -> std::result::Result<String, String> {
    let one = |prefix: &str| {
        let lines: Vec<&str> = identity.lines().filter_map(|l| l.strip_prefix(prefix)).collect();
        match lines[..] {
            [line] => Ok(line),
            _ => Err(format!("its identity file has {} `{prefix}…` lines, not one", lines.len())),
        }
    };
    let classic = one(PUBLIC_KEY)?;
    let point = match decode_recipient(classic) {
        Ok(Recipient::Tag(point)) => point,
        _ => return Err(format!("its public key is no age1tag1… recipient: {}", shown(classic))),
    };
    let ours = if kind == KeyKind::PostQuantum {
        let hybrid = one(PQ_PUBLIC_KEY)?;
        match decode_recipient(hybrid) {
            Ok(key @ Recipient::TagPq(_)) if key.p256_point() == Some(point) => hybrid,
            Ok(Recipient::TagPq(_)) => {
                return Err("its two public keys are not of one P-256 key".into());
            }
            _ => {
                return Err(format!(
                    "its post-quantum public key is no age1tagpq1… recipient: {}",
                    shown(hybrid)
                ));
            }
        }
    } else if identity.lines().any(|l| l.starts_with(PQ_PUBLIC_KEY)) {
        return Err("it made a post-quantum key where a classic one was asked for".into());
    } else {
        classic
    };
    if printed != ours {
        return Err(format!(
            "it printed the public key {:?} and wrote {:?}",
            shown(printed),
            shown(ours)
        ));
    }
    Ok(ours.to_string())
}

/// Create the key dir (0700, FIRST — the plugin writes nothing yet exits 0
/// into a missing dir) and the SE identity, with full post-verification.
/// Returns the SE public recipient. Removes the dir on failure.
pub(crate) fn create_se_identity(
    store: &Keystore,
    plugin: &std::path::Path,
    name: &str,
    access_control: &str,
    kind: KeyKind,
) -> Result<String> {
    store.ensure_dirs()?;
    let key_dir = store.key_dir(name);
    fs::create_dir_all(&key_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700))?;
    }

    let result = (|| -> Result<String> {
        let identity_path = store.identity_path(name);
        // As every age-family tool is started (`age_cmd::tool_cmd`): PATH
        // with Homebrew's bin, and no credential of ai-env's environment.
        let mut keygen = tool_cmd(plugin);
        keygen
            .arg("keygen")
            .arg(format!("--access-control={access_control}"))
            .arg("--recipient-type=tag");
        if kind == KeyKind::PostQuantum {
            keygen.arg("--pq");
        }
        let out = keygen
            .arg("-o")
            .arg(&identity_path)
            .output()
            .map_err(|e| CliError::Msg(format!("cannot run age-plugin-se: {e}")))?;
        let said = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            // The plugin prints its errors on stdout.
            bail!(
                "age-plugin-se keygen failed: {}",
                format!("{}\n{}", said.trim(), String::from_utf8_lossy(&out.stderr).trim()).trim()
            );
        }

        // Post-verify: file exists, exactly one SE identity, zero software
        // keys, and its public keys are the one the plugin printed.
        let unusable = |why: String| {
            CliError::Msg(format!(
                "age-plugin-se made no key ai-env can use: {why} — nothing was created. ai-env \
                 needs what age-plugin-se 0.3.0 writes: brew upgrade age-plugin-se (or, with \
                 0.3.0 installed, brew reinstall age-plugin-se), then run this again"
            ))
        };
        validate_identity_file(&identity_path).map_err(|e| unusable(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600))?;
        }
        let printed = said.lines().find_map(|l| l.strip_prefix("Public key: ")).unwrap_or("");
        enclave_recipient(&fs::read_to_string(&identity_path)?, printed, kind).map_err(unusable)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&key_dir);
    }
    result
}

/// Step 6's proof: age seals a probe to all of the key's recipients.txt, and
/// the pasted recovery identity opens it. Without one (`--no-recovery`) only
/// the sealing is proven: the enclave key would ask for Touch ID.
pub(crate) fn prove_key(
    store: &Keystore,
    age: &AgeTool,
    name: &str,
    pasted: Option<&Zeroizing<String>>,
) -> Result<()> {
    let probe = b"ai-env new key self-test";
    let sealed = age.encrypt(&store.recipients_path(name), probe)?;
    if let Some(identity) = pasted {
        if age.decrypt_with_identity_string(identity, &sealed)?.as_slice() != probe {
            bail!("self-test failed: the pasted identity does not decrypt the probe");
        }
    }
    Ok(())
}

pub fn keygen(store: &Keystore, age: &AgeTool, opts: &KeygenOpts) -> Result<()> {
    validate_new_key(&opts.name, &opts.access_control, opts.strongbox_entry.as_deref())?;
    let plugin = preflight_new_key(store, age, &opts.name)?;
    preflight_post_quantum("the keys you have keep working")?;
    // 1. The recovery identity comes before the enclave key, so a failure
    // here leaves nothing behind.
    let recovery = if opts.no_recovery { None } else { Some(age.keygen_recovery()?) };
    let key_dir = store.key_dir(&opts.name);
    let file_pub = create_se_identity(
        store,
        &plugin,
        &opts.name,
        &opts.access_control,
        KeyKind::PostQuantum,
    )?;

    // 4–6. Any failure from here on must remove the half-created key dir —
    // otherwise an identity.txt without recipients/meta lingers, referencing
    // an orphaned enclave key.
    let committed = (|| -> Result<()> {
        let mut recipients = format!(
            "# ai-env key {name}  (created {date})\n# Secure Enclave (daily, Touch ID):\n{file_pub}\n",
            name = opts.name,
            date = today_string(),
        );
        let mut meta = KeyMeta {
            created: today_string(),
            access_control: opts.access_control.clone(),
            recovery_recipient: None,
            strongbox_entry: None,
            recovery_verified: None,
            replaced_recovery: None,
        };
        let pasted = match recovery {
            Some(recovery) => {
                let entry = opts
                    .strongbox_entry
                    .clone()
                    .unwrap_or_else(|| entry_name(&opts.name, &recovery.1));
                Some(run_recovery_ceremony(
                    age,
                    &opts.name,
                    entry,
                    recovery,
                    &mut recipients,
                    &mut meta,
                )?)
            }
            None => {
                outprint(&format!(
                    "WARNING: key {:?} has NO recovery identity. If this Mac's Secure Enclave dies \
                     (theft, logic-board repair, erase-and-install), every file encrypted to this key \
                     is permanently unrecoverable. Encrypting with it requires --force.\n",
                    opts.name
                ))?;
                None
            }
        };
        write_atomic(&store.recipients_path(&opts.name), recipients.as_bytes())?;
        store.save_meta(&opts.name, &meta)?;
        prove_key(store, age, &opts.name, pasted.as_ref())
    })();
    if let Err(e) = committed {
        let _ = fs::remove_dir_all(&key_dir);
        return Err(e);
    }
    if store.default_key().is_none() {
        store.set_default(&opts.name)?;
    }

    outprint(&format!(
        "created post-quantum key {:?} (access control: {})\n  keystore : {}\n  \
         recipient: {}  (whole: ai-env keys show {})\n",
        opts.name,
        opts.access_control,
        store.key_dir(&opts.name).display(),
        shown(&file_pub),
        opts.name,
    ))?;
    if opts.access_control == "current-biometry"
        || opts.access_control == "current-biometry-and-passcode"
    {
        outprint(
            "  NOTE: current-biometry keys stop working if you add or remove a fingerprint\n",
        )?;
    }
    Ok(())
}

pub struct RestoreOpts {
    pub name: String,
    pub access_control: String,
    pub strongbox_entry: Option<String>,
    pub rekey: Option<std::path::PathBuf>,
    pub new_recovery: bool,
}

/// Recreate a usable named key from the Strongbox recovery identity: one
/// paste -> a NEW Secure Enclave key -> (optionally) existing files
/// re-encrypted to it. The old SE key is unrecoverable by design (CryptoKit
/// SE keys cannot be enumerated); this restores the WORKFLOW, not that key.
/// The new enclave key is of the recovery identity's kind, since age seals no
/// file to both: a classic identity gives a classic pair, as the key was.
/// `--new-recovery` replaces both halves, so its pair is post-quantum whatever
/// the old identity is.
/// When the key ALREADY exists and `--rekey` is given, no key is created and
/// only the sweep runs ([`sweep_only`]) — this is what the exit-4 advice tells
/// users to do.
pub fn restore(store: &Keystore, age: &AgeTool, opts: &RestoreOpts) -> Result<()> {
    // Catch a typo'd --rekey directory BEFORE any paste or key creation.
    if let Some(dir) = &opts.rekey {
        if !dir.is_dir() {
            bail!("--rekey {}: not a readable directory", dir.display());
        }
    }
    crate::rotate::check_records(store, &opts.name)?;
    if store.key_exists(&opts.name) && opts.rekey.is_some() && !opts.new_recovery {
        return sweep_only(store, age, opts);
    }

    validate_new_key(&opts.name, &opts.access_control, opts.strongbox_entry.as_deref())?;
    let plugin = preflight_new_key(store, age, &opts.name)?;
    // --new-recovery's identity is made before the old one is asked for and
    // before any enclave key, as keygen's is.
    let fresh = if opts.new_recovery {
        preflight_post_quantum(
            "a classic recovery identity still restores its key, without --new-recovery",
        )?;
        Some(age.keygen_recovery()?)
    } else {
        None
    };

    // Obtain + verify the recovery identity BEFORE creating anything — a bad
    // paste must leave the keystore untouched. The paste proves possession,
    // which is exactly what the keygen ceremony's paste-back verifies. With
    // --new-recovery the OLD identity is only needed to drive the --rekey
    // sweep (it is never stored).
    let mut pasted = Zeroizing::new(String::new());
    let mut recovery_recipient = String::new();
    let mut kind = KeyKind::PostQuantum;
    let mut earlier = false;
    let mut only = None;
    if !opts.new_recovery || opts.rekey.is_some() {
        let what = if opts.new_recovery {
            "OLD recovery identity (used only to re-encrypt existing files)"
        } else {
            "recovery identity"
        };
        let mut verified = false;
        for attempt in 1..=3 {
            let mut line = read_secret_from_tty(&format!(
                "Paste the {what} for {:?} from Strongbox (attempt {attempt}/3): ",
                opts.name
            ))?;
            trim_in_place(&mut line);
            if line.is_empty() {
                continue;
            }
            match age.identity_to_recipient(&line) {
                Ok(recipient) => {
                    recovery_recipient = recipient;
                    pasted = line;
                    verified = true;
                    break;
                }
                Err(e) => tty_print(&format!("{e}\n")),
            }
        }
        if !verified {
            bail!("no valid recovery identity provided — nothing was created");
        }
        earlier = is_earlier(store, &opts.name, &recovery_recipient);
        let also = also_of(store, &opts.name, &recovery_recipient);
        let old_of = opts.name.strip_suffix("-classic");
        if let Some(key) = old_of.filter(|key| is_earlier(store, key, &recovery_recipient)) {
            bail!(
                "that is the OLD recovery identity of key {key:?}, and a rotation of {key:?} needs \
                 the name {:?} for itself. {key:?} takes over the files it opens: ai-env keys \
                 restore {key} --rekey DIR, and paste this identity there — nothing was created",
                opts.name
            );
        }
        if let Some(dir) = opts.rekey.as_deref().filter(|_| opts.new_recovery) {
            only = confirmed(store, age, dir, &pasted, &opts.name, earlier, also.as_ref())?;
        } else {
            if earlier {
                bail!(
                    "that is the OLD recovery identity of {0:?}: a rotation replaced it, and key \
                     \"{0}-classic\" has it. Paste the NEW one, whose Strongbox entry ends in 8 \
                     characters of its recipient. If that is lost, ai-env keys restore {0} \
                     --new-recovery --rekey DIR makes another pair for the files the OLD one opens — \
                     nothing was created",
                    opts.name
                );
            }
            kind = recovery_kind(&recovery_recipient).ok_or_else(|| {
                CliError::Msg(format!(
                    "the pasted identity is no recovery identity ai-env knows (its recipient: {}) — \
                     nothing was created",
                    shown(&recovery_recipient)
                ))
            })?;
            if let Some(also) = &also {
                ask_to_share(&opts.name, also)?;
            }
        }
    }
    if kind == KeyKind::PostQuantum {
        preflight_post_quantum(
            "this recovery identity opens its files without a key: ai-env decrypt -i \
             IDENTITY_FILE",
        )?;
    }

    // New SE key (the paste is settled; from here failures clean up).
    let key_dir = store.key_dir(&opts.name);
    let file_pub =
        create_se_identity(store, &plugin, &opts.name, &opts.access_control, kind)?;

    let commit_result = (|| -> Result<()> {
        let mut recipients = format!(
            "# ai-env key {name}  (restored {date})\n# Secure Enclave (daily, Touch ID):\n{file_pub}\n",
            name = opts.name,
            date = today_string(),
        );
        let rotated = crate::rotate::predecessor(store, &opts.name);
        let mut meta = KeyMeta {
            created: today_string(),
            access_control: opts.access_control.clone(),
            recovery_recipient: None,
            strongbox_entry: None,
            recovery_verified: None,
            // A pair made anew after a rotation: files that one did not reach
            // open with the old key's identity still.
            replaced_recovery: rotated
                .and_then(|old| store.recovery_recipient_of(&old).ok().flatten()),
        };

        let saved = if let Some(fresh) = fresh {
            // Full fresh ceremony (compromise-suspected restores). Its entry
            // gets a name of its own: the OLD identity stays the only one that
            // opens the files not re-encrypted.
            outprint(
                "The recovery identity below is NEW. Keep the old Strongbox entry too: files \
                 that are not re-encrypted open only with the OLD identity.\n",
            )?;
            // Only one known or confirmed to be this key's: what it opens is taken
            // without a question from now on.
            if earlier || only.as_ref().is_some_and(|files| !files.is_empty()) {
                meta.replaced_recovery = Some(recovery_recipient);
            }
            let entry = opts
                .strongbox_entry
                .clone()
                .unwrap_or_else(|| entry_name(&opts.name, &fresh.1));
            Some(run_recovery_ceremony(age, &opts.name, entry, fresh, &mut recipients, &mut meta)?)
        } else {
            let entry = opts
                .strongbox_entry
                .clone()
                .unwrap_or_else(|| entry_name(&opts.name, &recovery_recipient));
            keep_recovery(&entry, &recovery_recipient, &mut recipients, &mut meta);
            None
        };
        write_atomic(&store.recipients_path(&opts.name), recipients.as_bytes())?;
        store.save_meta(&opts.name, &meta)?;
        prove_key(store, age, &opts.name, Some(saved.as_ref().unwrap_or(&pasted)))
    })();
    if let Err(e) = commit_result {
        let _ = fs::remove_dir_all(&key_dir);
        return Err(e);
    }
    // Only after the key is fully committed and self-tested (a failure above
    // removes the key dir — a default set earlier would dangle).
    if store.default_key().is_none() {
        store.set_default(&opts.name)?;
    }

    outprint(&format!(
        "restored key {:?} with a NEW Secure Enclave key (access control: {})\n  \
         keystore : {}\n  recipient: {}\n  \
         NOTE: the previous enclave key is orphaned; files encrypted to it open via this\n  \
         key only after re-encryption.\n",
        opts.name,
        opts.access_control,
        store.key_dir(&opts.name).display(),
        shown(&file_pub),
    ))?;
    outprint(&match kind {
        KeyKind::PostQuantum => {
            "  The pair is post-quantum: the enclave key and the recovery identity.\n".to_string()
        }
        KeyKind::Classic => format!(
            "  The pair is classic, as its recovery identity is: age seals no file to a classic\n  \
             and a post-quantum recipient together. For a post-quantum pair, run:\n  \
             ai-env keys rotate {} --rekey DIR\n",
            opts.name
        ),
    })?;

    match &opts.rekey {
        // In --new-recovery mode this sweeps with the OLD pasted identity
        // (the only one that opens the existing files); it was never stored.
        Some(dir) if opts.new_recovery => {
            let whose = if earlier { Pasted::Old } else { Pasted::Unknown };
            run_sweep(store, age, dir, &pasted, &opts.name, whose, only.as_deref())?;
            outprint(&format!(
                "files elsewhere that were encrypted before now open only with the OLD recovery\n\
                 identity: for each such directory, run ai-env keys restore {} --rekey DIR\n\
                 and paste the OLD identity\n",
                opts.name
            ))?;
        }
        Some(dir) => run_sweep(store, age, dir, &pasted, &opts.name, Pasted::First, None)?,
        None if opts.new_recovery => outprint(&format!(
            "files encrypted before now open only with the OLD recovery identity. To re-encrypt\n\
             them, run ai-env keys restore {} --rekey DIR and paste the OLD identity\n",
            opts.name
        ))?,
        None => outprint(
            "run with --rekey DIR (or re-run: ai-env keys restore … --rekey . — the key \
             stays, only the files are re-encrypted) so Touch ID opens them again\n",
        )?,
    }
    Ok(())
}

/// Whose recovery identity a sweep opens the files with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pasted {
    /// The key's own, held to the recipient the key stores.
    Own,
    /// The one the key was made from a moment ago: nothing here tells whether
    /// it was the right one.
    First,
    /// An earlier one of this key, which `--new-recovery` or a rotation
    /// replaced. What it alone opens is lost with it, so no message may make it
    /// look useless.
    Old,
    /// One ai-env knows nothing of: an earlier one from before that was
    /// recorded, or that of a key which is not here.
    Unknown,
}

/// Whether `derived` is the recipient of a recovery identity that a
/// `--new-recovery` or a rotation replaced at key `name`.
fn is_earlier(store: &Keystore, name: &str, derived: &str) -> bool {
    let replaced = store.load_meta(name).and_then(|m| m.replaced_recovery);
    let old = crate::rotate::predecessor(store, name);
    let old = old.and_then(|old| store.recovery_recipient_of(&old).ok().flatten());
    [replaced, old].iter().flatten().any(|r| r == derived)
}

/// Another key here that has the recovery identity with the recipient `derived`,
/// or had it before its present one. An ai-env before this one let two keys
/// share an identity, so this alone does not make a paste a wrong one.
struct Also {
    key: String,
    before: bool,
}

fn also_of(store: &Keystore, name: &str, derived: &str) -> Option<Also> {
    let old = crate::rotate::predecessor(store, name);
    let others: Vec<_> = store
        .keys()
        .into_iter()
        .filter(|(key, _)| key != name && Some(key) != old.as_ref())
        .collect();
    let has = |key: &str| {
        store.recovery_recipient_of(key).ok().flatten().as_deref() == Some(derived)
    };
    if let Some((key, _)) = others.iter().find(|(key, _)| has(key)) {
        return Some(Also { key: key.clone(), before: false });
    }
    others
        .into_iter()
        .find(|(_, meta)| meta.replaced_recovery.as_deref() == Some(derived))
        .map(|(key, _)| Also { key, before: true })
}

impl Also {
    fn told(&self) -> String {
        if self.before {
            format!("Key {:?} here had this recovery identity before the one it has now.", self.key)
        } else {
            format!("Key {:?} here has this recovery identity.", self.key)
        }
    }
}

pub(crate) fn typed_yes(question: &str) -> Result<bool> {
    let mut answer = read_from_tty(&format!("{question} Type yes: "), true)?;
    trim_in_place(&mut answer);
    Ok(answer.eq_ignore_ascii_case("yes"))
}

/// Asks before key `name` is made from an identity another key here has.
fn ask_to_share(name: &str, also: &Also) -> Result<()> {
    let other = &also.key;
    // A key that has another identity by now was not made from this one.
    let mistake = if also.before {
        String::new()
    } else {
        format!(
            "If {other:?} was made from it by mistake, answer no, then ai-env keys forget {other} \
             --yes, and run\nthis again.\n"
        )
    };
    tty_print(&format!(
        "{}\nTwo keys can share one: if it is {name:?}'s too, type yes. Answer no if you took the \
         wrong entry, or\nif you want the files of {other:?} to open again: ai-env keys restore {other} \
         --rekey DIR.\n{mistake}",
        also.told()
    ));
    if typed_yes(&format!("Make key {name:?} from it?"))? {
        return Ok(());
    }
    bail!("nothing was created")
}

/// The files under `dir` a sweep with an identity `name` does not have may take:
/// `None` for all it opens, as it is known to be an earlier one of `name` alone.
/// Otherwise they are listed, and none is without a `yes`.
fn confirmed(
    store: &Keystore,
    age: &AgeTool,
    dir: &std::path::Path,
    pasted: &Zeroizing<String>,
    name: &str,
    earlier: bool,
    also: Option<&Also>,
) -> Result<Option<Vec<PathBuf>>> {
    if earlier && also.is_none() {
        return Ok(None);
    }
    let files = crate::commands::opened_by(store, age, dir, pasted, name)?;
    if !files.is_empty() {
        ask_about(name, &files, also, store.key_exists(name))?;
    }
    Ok(Some(files))
}

/// `keys restore NAME --rekey DIR` on an EXISTING key: only re-encrypt — the
/// working remedy for exit 4 after a restore that skipped the sweep. The paste
/// is the key's own recovery identity, held to the recipient the key stores
/// (which counts as the quarterly drill), or an OLDER one, after a
/// `--new-recovery` or a rotation: nothing else opens the files that one left.
/// With one that ai-env does not know as the key's, or that another key here has
/// too, the files it opens are listed and nothing is changed before a `yes`.
fn sweep_only(store: &Keystore, age: &AgeTool, opts: &RestoreOpts) -> Result<()> {
    // A key nothing may be sealed with is refused before the paste.
    store.check_own_recipients(&opts.name)?;
    if let Some(why) = age.plugin_se_too_old() {
        bail!("{why} (nothing was changed)");
    }
    let mut meta = store.load_meta(&opts.name).ok_or_else(|| {
        CliError::Msg(format!("key {:?} exists but its meta.toml is unreadable", opts.name))
    })?;
    let expected = meta.recovery_recipient.clone().ok_or_else(|| {
        CliError::Msg(format!(
            "key {:?} was created with --no-recovery — there is no recovery identity to \
             sweep with",
            opts.name
        ))
    })?;
    outprint(&format!(
        "key {0:?} already exists — sweep-only mode (no new key will be created). If Touch ID opens \
         no\nfile with it (its keystore came from another Mac), stop here. With its recovery identity at \
         hand:\nai-env keys forget {0} --yes, then this command again makes one that does.\n",
        opts.name
    ))?;

    let dir = opts.rekey.as_deref().expect("sweep_only requires --rekey");
    let mut pasted = Zeroizing::new(String::new());
    let mut whose = None;
    let mut only = None;
    for attempt in 1..=3 {
        let mut line = read_secret_from_tty(&format!(
            "Paste the recovery identity for {:?} from Strongbox (attempt {attempt}/3): ",
            opts.name
        ))?;
        trim_in_place(&mut line);
        if line.is_empty() {
            continue;
        }
        match age.identity_to_recipient(&line) {
            Ok(derived) if derived == expected => {
                pasted = line;
                whose = Some(Pasted::Own);
                break;
            }
            Ok(derived) => {
                let earlier = is_earlier(store, &opts.name, &derived);
                let also = also_of(store, &opts.name, &derived);
                if recovery_kind(&derived) == Some(KeyKind::PostQuantum)
                    && store.kind_of(&opts.name) == Some(KeyKind::Classic)
                {
                    let name = &opts.name;
                    let instead = match &also {
                        Some(also) => format!(
                            "{} For its files: ai-env keys restore {} --rekey DIR",
                            also.told(),
                            also.key
                        ),
                        None => format!(
                            "If it is {name:?}'s, the key was made here from an OLDER one: ai-env \
                             keys forget {name} --yes, then ai-env keys restore {name} --rekey DIR \
                             with this identity. If it is another key's: ai-env keys restore OTHER \
                             --rekey DIR"
                        ),
                    };
                    bail!(
                        "that identity is post-quantum, and key {name:?} is classic: re-encrypted to \
                         the key, the files it opens would lose that protection, and it would open \
                         them no more (nothing was changed). {instead}"
                    );
                }
                outprint(&if earlier {
                    format!(
                        "this is the OLD recovery identity of key {0:?}: the files it opens are \
                         re-encrypted to the\nkey, and any other stays as it is.\n",
                        opts.name
                    )
                } else {
                    format!(
                        "this is not the recovery identity key {:?} has now (its recipient: {}; \
                         the key's: {}),\nand ai-env does not know it as an earlier one.\n",
                        opts.name,
                        shown(&derived),
                        shown(&expected),
                    )
                })?;
                only = confirmed(store, age, dir, &line, &opts.name, earlier, also.as_ref())?;
                if let Some(also) = also.filter(|_| !earlier && only == Some(Vec::new())) {
                    bail!(
                        "{} It opens no file under {} that needs it — nothing was changed. Paste the \
                         identity of {:?}, or for the files of {3:?}: ai-env keys restore {3} --rekey \
                         DIR",
                        also.told(),
                        dir.display(),
                        opts.name,
                        also.key
                    );
                }
                pasted = line;
                whose = Some(if earlier { Pasted::Old } else { Pasted::Unknown });
                break;
            }
            Err(e) => tty_print(&format!("{e}\n")),
        }
    }
    let Some(whose) = whose else {
        bail!("no valid recovery identity provided — nothing was changed");
    };
    if whose == Pasted::Own {
        // Possession, the stored recipient, and a probe sealed as the files
        // are about to be: that IS the quarterly drill.
        prove_key(store, age, &opts.name, Some(&pasted))?;
        meta.recovery_verified = Some(today_string());
        store.save_meta(&opts.name, &meta)?;
    }

    run_sweep(store, age, dir, &pasted, &opts.name, whose, only.as_deref())
}

/// Asks before the `files` the pasted identity opens become key `name`'s, which
/// is there already (`exists`) or about to be made.
fn ask_about(name: &str, files: &[PathBuf], also: Option<&Also>, exists: bool) -> Result<()> {
    let mut text = String::from("It opens:\n");
    for file in files {
        text.push_str(&format!("  {}\n", file.display()));
    }
    text.push_str(&format!(
        "Re-encrypted, they open with key {name:?} (Touch ID, or the recovery identity it {} now), \
         and\nNO LONGER with the identity you pasted. That is right if it is an EARLIER recovery \
         identity of\n{name:?}.\n",
        if exists { "has" } else { "gets" }
    ));
    text.push_str(&match also {
        Some(also) => format!(
            "{} For its files answer no, then:\nai-env keys restore {} --rekey DIR.\n",
            also.told(),
            also.key
        ),
        None => "If it is another key's, answer no and make that key: ai-env keys restore OTHER \
                 --rekey DIR.\n"
            .to_string(),
    });
    if exists {
        text.push_str(&format!(
            "If it is the one {name:?} should have, the key was made from a wrong one: answer no, \
             then ai-env keys\nforget {name} --yes, and ai-env keys restore {name} --rekey DIR.\n"
        ));
    }
    tty_print(&text);
    if typed_yes(&format!("Re-encrypt these {} file(s)?", files.len()))? {
        return Ok(());
    }
    bail!("nothing was {}", if exists { "changed" } else { "created" })
}

/// Run the software-identity sweep and report: loud when the identity opened
/// nothing (a wrong-but-valid paste must not look like success) and failing
/// when files could not be re-encrypted. `only`: the files it may take, where
/// that was asked for ([`confirmed`]).
fn run_sweep(
    store: &Keystore,
    age: &AgeTool,
    dir: &std::path::Path,
    pasted: &Zeroizing<String>,
    name: &str,
    whose: Pasted,
    only: Option<&[PathBuf]>,
) -> Result<()> {
    let crate::commands::Sweep { done, skipped, too_large, links, failed } =
        crate::commands::restore_rekey_sweep(store, age, dir, pasted, name, only)?;
    if done + skipped + too_large + links + failed == 0 {
        outprint(&format!("no ai-env containers found under {}\n", dir.display()))?;
        return Ok(());
    }
    outprint(&format!(
        "re-encrypted {done} file(s) to key {name:?} ({skipped} skipped, {failed} failed)\n"
    ))?;
    if too_large > 0 {
        outprint(&format!(
            "{too_large} file(s) named above are too large for key {name:?} and stay sealed as \
             they were: open one with its recovery identity (ai-env decrypt -i IDENTITY_FILE), \
             split it, and encrypt the parts\n"
        ))?;
    }
    if links > 0 {
        outprint(&format!(
            "{links} link(s) named above lead to files in other folders: give those folders to this \
             command for them\n"
        ))?;
    }
    if done == 0 && skipped > 0 {
        let dir = dir.display();
        outprint(&match whose {
            // Known to be the key's: what it does not open is not for it.
            Pasted::Own => format!(
                "no file under {dir} was for this identity: each is another key's, or was sealed to \
                 an EARLIER\nrecovery identity of {name:?}, which this command takes too.\n"
            ),
            Pasted::Old => format!(
                "no file under {dir} needs this OLD recovery identity. KEEP it all the same: a file \
                 in another\nfolder, in git history or in a backup may open with it alone. One here \
                 that no key opens may need\nthe recovery identity {name:?} has now: run this again \
                 with that one.\n"
            ),
            Pasted::First | Pasted::Unknown => format!(
                "WARNING: the pasted identity opened NONE of the {skipped} container(s) under {dir}, \
                 which are sealed\nas they were. They may be another key's, or sealed to an earlier or \
                 later recovery identity of\n{name:?}. Keep this one.{}\n",
                if whose == Pasted::First {
                    format!(
                        " If it is not {name:?}'s, make the key again from the right one:\nai-env \
                         keys forget {name} --yes, then ai-env keys restore {name} --rekey DIR."
                    )
                } else {
                    String::new()
                }
            ),
        })?;
    }
    if failed > 0 {
        bail!(
            "{failed} file(s) could not be re-encrypted — fix the cause above and re-run: \
             ai-env keys restore {name} --rekey {}{}",
            dir.display(),
            match whose {
                Pasted::Own | Pasted::First => "",
                Pasted::Old | Pasted::Unknown => {
                    ", and paste the same OLD identity again: it may be all that opens them, so \
                     keep its Strongbox entry"
                }
            }
        );
    }
    Ok(())
}

/// Writes the recovery half of a key, whose identity was just pasted, into its
/// recipients.txt text and its meta.
fn keep_recovery(entry: &str, recipient: &str, recipients: &mut String, meta: &mut KeyMeta) {
    recipients.push_str(&format!("# recovery (Strongbox: {entry}):\n{recipient}\n"));
    meta.recovery_recipient = Some(recipient.to_string());
    meta.strongbox_entry = Some(entry.to_string());
    meta.recovery_verified = Some(today_string());
}

/// Steps 4–5 with `recovery`, the identity step 1 generated: shown once under
/// the Strongbox name `entry`, then pasted back. Returns what was pasted.
pub(crate) fn run_recovery_ceremony(
    age: &AgeTool,
    name: &str,
    entry: String,
    recovery: (Zeroizing<String>, String),
    recipients: &mut String,
    meta: &mut KeyMeta,
) -> Result<Zeroizing<String>> {
    let (secret, recipient) = recovery;
    // The shown text holds the secret too: wiped like it.
    outprint(&Zeroizing::new(format!(
        "\n════════════════ RECOVERY IDENTITY for key {name:?} ════════════════\n\
         \n\
             {}\n\
         \n\
           1. Create a Strongbox entry named:  {entry}\n\
           2. Paste the AGE-SECRET-KEY line above ({} characters) into it and SAVE.\n\
           3. Optionally print it and store the sheet outside this room.\n\
         \n\
           ai-env does NOT store this key anywhere. This is the ONLY time it\n\
           is shown. Without it, this key's files die with this Mac.\n\
         ══════════════════════════════════════════════════════════════════\n\n",
        &**secret,
        secret.len(),
    )))?;

    // Paste-back: proves the secret survived the trip to Strongbox.
    for attempt in 1..=3 {
        let mut pasted = read_secret_from_tty(&format!(
            "Paste the recovery identity back to confirm you saved it (attempt {attempt}/3): "
        ))?;
        trim_in_place(&mut pasted);
        if pasted.is_empty() {
            continue;
        }
        // Self-test with THE PASTED STRING: derive its recipient and
        // round-trip a probe through age — never touching disk.
        match age.identity_to_recipient(&pasted) {
            Ok(derived) if derived == recipient => {
                let probe = b"ai-env recovery self-test";
                let tmp_rec = tempfile::NamedTempFile::new()
                    .map_err(|e| CliError::Msg(format!("tempfile: {e}")))?;
                fs::write(tmp_rec.path(), format!("{recipient}\n"))?;
                let ct = age.encrypt(tmp_rec.path(), probe)?;
                let pt = age.decrypt_with_identity_string(&pasted, &ct)?;
                if &**pt == probe {
                    keep_recovery(&entry, &recipient, recipients, meta);
                    return Ok(pasted);
                }
                tty_print("self-test decrypt failed — paste the exact AGE-SECRET-KEY line\n");
            }
            Ok(_) => tty_print("that identity does not match the one shown above\n"),
            Err(e) => tty_print(&format!("{e}\n")),
        }
    }
    bail!("recovery identity was not verified — key NOT created (nothing to lose yet)");
}

/// The kind of pair a recovery identity makes, from the recipient `age-keygen
/// -y` derived of it: post-quantum for `age1pq1…`, classic for the X25519
/// `age1…` of a key made before those. `None`: no recovery identity ai-env
/// makes.
fn recovery_kind(recipient: &str) -> Option<KeyKind> {
    match decode_recipient(recipient) {
        Ok(Recipient::Pq(_)) => Some(KeyKind::PostQuantum),
        Ok(Recipient::X25519(_)) => Some(KeyKind::Classic),
        _ => None,
    }
}

fn find_plugin() -> Option<std::path::PathBuf> {
    std::env::split_paths(&effective_path())
        .map(|d| d.join("age-plugin-se"))
        .find(|p| p.is_file())
}

pub fn today_string() -> String {
    // Date-only, from the C library (no chrono dependency).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = now / 86_400;
    // Civil-from-days (Howard Hinnant's algorithm), date only.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn outprint(s: &str) -> Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(s.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// What a terminal's own line editing does with a byte, for the prompt that
/// reads without it ([`read_line`]): the characters are the terminal's.
struct LineKeys {
    erase: u8,
    kill: u8,
    eof: u8,
}

/// Read one '\n'-terminated line byte-wise into Zeroizing storage. No
/// BufReader: nothing buffers the secret outside the returned wrapper, and
/// nothing past the newline is consumed. The one-byte read buffer is
/// Zeroizing too, so its wipe cannot be optimised away. With `keys` a person
/// types it: a character can be taken back, and so can the line.
fn read_secret_line(f: &mut fs::File, keys: Option<&LineKeys>) -> Result<Zeroizing<String>> {
    use std::io::Read;
    // Allocated once at the cap below: a growing buffer would leave partial
    // copies of the secret in freed heap at each reallocation.
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(4096));
    let mut b: Zeroizing<[u8; 1]> = Zeroizing::new([0u8; 1]);
    loop {
        match f.read(&mut b[..]) {
            Ok(0) => break,
            Ok(_) => {
                if b[0] == b'\n' {
                    break;
                }
                if let Some(keys) = keys {
                    if b[0] == b'\r' || b[0] == keys.eof {
                        break;
                    } else if b[0] == keys.kill {
                        buf.clear();
                        continue;
                    } else if b[0] == keys.erase || b[0] == 0x08 {
                        // A whole character: its last byte and what led to it.
                        while buf.pop().is_some_and(|byte| byte & 0xC0 == 0x80) {}
                        continue;
                    }
                }
                if buf.len() >= 4096 {
                    bail!("pasted line is too long");
                }
                buf.push(b[0]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let s = std::str::from_utf8(&buf)
        .map_err(|_| CliError::Msg("pasted input is not valid UTF-8".into()))?;
    Ok(Zeroizing::new(s.to_string()))
}

/// A dup of fd 0 as a File: reading through it never touches the
/// process-global `std::io::stdin()` buffer, which lives (un-zeroized) for
/// the rest of the process once a secret has passed through it.
pub(crate) fn stdin_file() -> Result<fs::File> {
    // SAFETY: dup of fd 0; on success the new descriptor is exclusively ours.
    let fd = unsafe { libc::dup(0) };
    if fd < 0 {
        return Err(CliError::Msg("cannot read stdin".into()));
    }
    use std::os::fd::FromRawFd;
    // SAFETY: fd is a freshly dup'd descriptor owned by this File.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

/// Trim ASCII/Unicode whitespace in place — the buffer never leaves the
/// caller's Zeroizing wrapper (no `.trim().to_string()` orphan copy).
pub fn trim_in_place(s: &mut String) {
    s.truncate(s.trim_end().len());
    let lead = s.len() - s.trim_start().len();
    if lead > 0 {
        s.drain(..lead);
    }
}

/// Diagnostics for the paste loops go to the channel the user is typing on:
/// /dev/tty when that is where the prompt went, stderr in the piped-stdin
/// paths — never stdout, which may be redirected to a file.
pub(crate) fn tty_print(s: &str) {
    let stdin_paste = std::env::var("AI_ENV_PASTE_STDIN").as_deref() == Ok("1");
    if !stdin_paste {
        if let Ok(mut t) = fs::OpenOptions::new().write(true).open("/dev/tty") {
            let _ = t.write_all(s.as_bytes());
            return;
        }
    }
    eprint!("{s}");
}

/// Read a line from /dev/tty with echo disabled (the pasted secret must not
/// land in the terminal scrollback a second time). Any unread tty input —
/// the rest of a multi-line paste — is DISCARDED before returning: a queued
/// `AGE-SECRET-KEY` line delivered to the shell after exit would be echoed,
/// executed, and persisted to shell history.
pub fn read_secret_from_tty(prompt: &str) -> Result<Zeroizing<String>> {
    read_from_tty(prompt, false)
}

/// [`read_secret_from_tty`]; with `shown` for an answer that is no secret,
/// which the terminal shows as it is typed.
fn read_from_tty(prompt: &str, shown: bool) -> Result<Zeroizing<String>> {
    // Automation/tests: force the piped-stdin path (never used interactively).
    if std::env::var("AI_ENV_PASTE_STDIN").as_deref() == Ok("1") {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            eprint!("{prompt}");
            return read_secret_line(&mut stdin_file()?, None);
        }
    }
    let tty = fs::OpenOptions::new().read(true).write(true).open("/dev/tty");
    let tty = match tty {
        Ok(t) => t,
        Err(_) => {
            // No controlling terminal. If stdin is piped (scripts, tests),
            // read the secret from it — it still never touches argv or disk.
            use std::io::IsTerminal;
            if !std::io::stdin().is_terminal() {
                eprint!("{prompt}");
                return read_secret_line(&mut stdin_file()?, None);
            }
            return Err(CliError::Msg(
                "no terminal available for the paste step — run interactively \
                 (or use --no-recovery for a throwaway key)"
                    .into(),
            ));
        }
    };
    read_line(tty, prompt, shown)
}

/// [`read_secret_tty_only`]'s refusal when this process has no controlling
/// terminal (exit 5).
pub const NO_TTY: &str = "no terminal (/dev/tty) to read it from: it is never read from a pipe, a file or the environment";

/// Read a secret line from `/dev/tty` only (S8 operators: the deployer key
/// `ai-env as deployer` asks for, the hand-over's Enter prompts and
/// paste-backs): the prompt goes to `/dev/tty`, the line is read with echo off
/// and any unread input is flushed, as in [`read_secret_from_tty`], but there
/// is no fallback: without `/dev/tty` it is exit 5 ([`NO_TTY`]), never a read
/// from stdin. Debug builds only: `AI_ENV_PASTE_STDIN=1` with a stdin that is
/// not a terminal reads the line from stdin, the prompt on stderr (the tests'
/// pipe); release builds ignore the variable. An empty line is returned as
/// it is (callers treat it as cancelled).
pub fn read_secret_tty_only(prompt: &str) -> Result<Zeroizing<String>> {
    use std::io::IsTerminal;
    let knob = std::env::var("AI_ENV_PASTE_STDIN").ok();
    if tty_only_reads_stdin(cfg!(debug_assertions), knob.as_deref(), std::io::stdin().is_terminal()) {
        eprint!("{prompt}");
        return read_secret_line(&mut stdin_file()?, None);
    }
    read_secret_dev_tty(prompt)
}

/// [`read_secret_tty_only`] without the debug builds' stdin knob, in any
/// build: `/dev/tty` or exit 5 ([`NO_TTY`]). For a command whose stdin is
/// never the person (the hand-over's is the JSON pipe), where
/// `AI_ENV_PASTE_STDIN=1` left exported could only answer its prompts from
/// that pipe.
pub fn read_secret_dev_tty(prompt: &str) -> Result<Zeroizing<String>> {
    let tty = fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_| CliError::AuthUnavailable(NO_TTY.into()))?;
    read_line(tty, prompt, false)
}

/// Does [`read_secret_tty_only`] read stdin instead of `/dev/tty`? Only in a
/// debug build (`debug`), with `AI_ENV_PASTE_STDIN` exactly `1` (`knob`) and
/// a stdin that is not a terminal.
fn tty_only_reads_stdin(debug: bool, knob: Option<&str>, stdin_is_terminal: bool) -> bool {
    debug && knob == Some("1") && !stdin_is_terminal
}

/// RAII echo restore: runs on normal return AND on unwind, so a panic
/// mid-read does not leave the user's terminal with echo disabled.
/// TCSAFLUSH also discards all unread tty input on the way out, so
/// leftover pasted lines can never reach the shell.
/// (A default-action SIGINT still bypasses this — shells reset echo on
/// the next prompt in practice.)
struct EchoGuard {
    fd: i32,
    saved: libc::termios,
    /// Whether `fd` is a terminal whose settings are known.
    active: bool,
}

impl EchoGuard {
    /// The settings of `fd` kept, then its echo and line editing off when `silent`.
    fn new(fd: i32, silent: bool) -> EchoGuard {
        // SAFETY: plain termios calls on a valid fd the caller owns.
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        let active = unsafe { libc::tcgetattr(fd, &mut term) } == 0;
        let guard = EchoGuard { fd, saved: term, active };
        if active && silent {
            term.c_lflag &= !(libc::ECHO | libc::ICANON);
            term.c_cc[libc::VMIN] = 1;
            term.c_cc[libc::VTIME] = 0;
            unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) };
        }
        guard
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: restoring termios state we captured on a valid fd.
            unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.saved) };
        }
    }
}

/// The terminal's echo kept off across several prompts ([`echo_off`]); its
/// settings are put back, and unread input dropped, when this is dropped.
pub struct Silence {
    // Dropped first: it needs the terminal below.
    _echo: EchoGuard,
    _tty: fs::File,
}

/// Echo off on `/dev/tty` until the [`Silence`] is dropped, for a command that
/// asks for a secret more than once and works in between (a clear of the
/// clipboard takes a moment): each prompt alone would have the terminal echo
/// again there, and show a key pasted before the next prompt. What is typed
/// meanwhile is the next prompt's answer. `None` without a terminal.
#[must_use]
pub fn echo_off() -> Option<Silence> {
    use std::os::fd::AsRawFd;
    let tty = fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
    let echo = EchoGuard::new(tty.as_raw_fd(), true);
    echo.active.then_some(Silence { _echo: echo, _tty: tty })
}

/// The prompt on `tty`, then one line read from it with echo off; on the way
/// out the terminal is restored and every unread byte of input is flushed
/// (`TCSAFLUSH`), so the rest of a multi-line paste never reaches the shell.
/// The terminal's line editing is off too: it holds 1024 bytes and then takes
/// no Enter, so a longer paste (a post-quantum recipient has 1959 characters)
/// would hang the prompt. Ctrl-C and Ctrl-Z work as ever. `shown`: a line that
/// is no secret, read with the terminal as it is.
fn read_line(mut tty: fs::File, prompt: &str, shown: bool) -> Result<Zeroizing<String>> {
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    use std::os::fd::AsRawFd;
    let fd = tty.as_raw_fd();
    let guard = EchoGuard::new(fd, !shown);
    let have_termios = guard.active;
    let silent = have_termios && !shown;
    let control = |which: usize| guard.saved.c_cc[which];
    let keys = LineKeys {
        erase: control(libc::VERASE),
        kill: control(libc::VKILL),
        eof: control(libc::VEOF),
    };
    let read_result = read_secret_line(&mut tty, silent.then_some(&keys));
    drop(guard); // restore echo + flush queued paste leftovers
    if !have_termios {
        // No termios on this tty: still drop any queued paste leftovers.
        // SAFETY: plain tcflush on a valid fd we own.
        unsafe { libc::tcflush(fd, libc::TCIFLUSH) };
    }
    if !shown {
        let _ = tty.write_all(b"\n");
    }
    read_result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tty-only reader (S8 operators) reads stdin only in a debug build,
    /// with `AI_ENV_PASTE_STDIN=1` and a stdin that is not a terminal (the
    /// tests' pipe); a release build ignores the variable, and anything else
    /// reads `/dev/tty` or refuses with exit 5.
    #[test]
    fn the_tty_only_reader_takes_stdin_only_in_debug_builds_with_the_knob() {
        assert!(tty_only_reads_stdin(true, Some("1"), false), "debug, the knob, a pipe: the tests' path");
        for (knob, stdin_is_terminal) in [(Some("1"), false), (Some("1"), true), (None, false), (Some("0"), false)] {
            assert!(!tty_only_reads_stdin(false, knob, stdin_is_terminal), "a release build ignores AI_ENV_PASTE_STDIN={knob:?} (stdin a terminal: {stdin_is_terminal})");
        }
        for (knob, stdin_is_terminal) in [(Some("1"), true), (None, false), (Some("0"), false), (Some(""), false), (Some("1 "), false), (Some("yes"), false)] {
            assert!(!tty_only_reads_stdin(true, knob, stdin_is_terminal), "AI_ENV_PASTE_STDIN={knob:?} (stdin a terminal: {stdin_is_terminal}): /dev/tty only");
        }
        let refused = CliError::AuthUnavailable(NO_TTY.into());
        assert_eq!((refused.exit_code(), refused.to_string().as_str()), (5, "no terminal (/dev/tty) to read it from: it is never read from a pipe, a file or the environment"));
    }

    /// Each post-quantum recovery identity gets a Strongbox name of its own, so
    /// that saving a new one never replaces the one older files need; the same
    /// identity gets the same name again. A classic one keeps the name it was
    /// saved under.
    #[test]
    fn each_recovery_identity_has_a_strongbox_name_of_its_own() {
        use crate::age_material::{pq_recipient, x25519_recipient};
        let (one, two) = (pq_recipient(), pq_recipient());
        assert_eq!(entry_name("k", &one), format!("ai-env: k recovery (…{})", &one[one.len() - 8..]));
        assert_ne!(entry_name("k", &one), entry_name("k", &two));
        assert_eq!(entry_name("k", &x25519_recipient()), "ai-env: k recovery");
    }

    /// The pair a pasted recovery identity makes follows the recipient
    /// `age-keygen -y` derives: `age1pq1…` a post-quantum one, X25519 `age1…` a
    /// classic one, and an enclave recipient or anything undecodable none. The
    /// recipients are stand-ins made when the test runs
    /// (`crate::age_material`): this only decodes them.
    #[test]
    fn a_recovery_identity_makes_a_pair_of_its_own_kind() {
        use crate::age_material::{pq_recipient, stand_in_point, tag_recipient, tagpq_recipient, x25519_recipient};
        let (x25519, pq) = (x25519_recipient(), pq_recipient());
        assert_eq!(recovery_kind(&x25519), Some(KeyKind::Classic), "{x25519}");
        assert!(pq.starts_with("age1pq1") && pq.len() == 1959, "{pq}");
        assert_eq!(recovery_kind(&pq), Some(KeyKind::PostQuantum), "{pq}");
        let (tag, tagpq) = (tag_recipient(&stand_in_point()), tagpq_recipient());
        for other in [tag.as_str(), tagpq.as_str(), &x25519[..x25519.len() - 1], &pq[..pq.len() - 1], "age1pq1", ""] {
            assert_eq!(recovery_kind(other), None, "{other}");
        }
    }

    /// What age-plugin-se printed and wrote for a new key must agree: a
    /// post-quantum key's recipient is its one second line, for the P-256 key
    /// of the first; a classic key has the first line alone. Anything else is
    /// no key, and the reason says what is wrong.
    #[test]
    fn a_new_enclave_keys_public_keys_agree_or_it_is_refused() {
        use crate::age_material::{
            hybrid_identity, hybrid_recipient, keystore_identity, pq_recipient, stand_in_hybrid,
            stand_in_point, tag_recipient, tagpq_recipient, x25519_recipient,
        };
        use KeyKind::{Classic, PostQuantum};
        let (key, point) = stand_in_hybrid();
        let (tag, tagpq) = (tag_recipient(&point), hybrid_recipient(&key));
        let (hybrid, classic) = (hybrid_identity(&key, &point), keystore_identity(&tag));
        assert_eq!(enclave_recipient(&hybrid, &tagpq, PostQuantum), Ok(tagpq.clone()));
        assert_eq!(enclave_recipient(&classic, &tag, Classic), Ok(tag.clone()));

        let not_one = |n: usize, line: &str| format!("its identity file has {n} `{line}…` lines, not one");
        let second = format!("{PQ_PUBLIC_KEY}{tagpq}\n");
        let cut = &tagpq[..tagpq.len() - 1];
        for (identity, printed, kind, why) in [
            (classic.clone(), tagpq.as_str(), PostQuantum, not_one(0, PQ_PUBLIC_KEY)),
            (format!("{hybrid}{second}"), &tagpq, PostQuantum, not_one(2, PQ_PUBLIC_KEY)),
            (second, &tagpq, PostQuantum, not_one(0, PUBLIC_KEY)),
            (format!("{classic}{PUBLIC_KEY}{tag}\n"), &tag, Classic, not_one(2, PUBLIC_KEY)),
            (hybrid.replace(&tag, &tag_recipient(&stand_in_point())), &tagpq, PostQuantum, "its two public keys are not of one P-256 key".into()),
            (hybrid.replace(&tagpq, &tagpq_recipient()), &tagpq, PostQuantum, "its two public keys are not of one P-256 key".into()),
            (hybrid.replace(&tag, &x25519_recipient()), &tagpq, PostQuantum, "its public key is no age1tag1… recipient: age1".into()),
            (hybrid.replace(&tagpq, &pq_recipient()), &tagpq, PostQuantum, "its post-quantum public key is no age1tagpq1… recipient: age1pq1".into()),
            (hybrid.replace(&tagpq, cut), cut, PostQuantum, "its post-quantum public key is no age1tagpq1… recipient: age1tagpq1".into()),
            (hybrid.clone(), &tag, PostQuantum, format!("it printed the public key {tag:?} and wrote \"age1tagpq1")),
            (hybrid.clone(), "", PostQuantum, "it printed the public key \"\" and wrote \"age1tagpq1".into()),
            (hybrid, &tag, Classic, "it made a post-quantum key where a classic one was asked for".into()),
            (classic, &tagpq, Classic, "it printed the public key \"age1tagpq1".into()),
        ] {
            let said = enclave_recipient(&identity, printed, kind).unwrap_err();
            assert!(said.starts_with(&why), "{said:?}, not {why:?}");
            assert!(said.len() < 300, "no whole post-quantum recipient: {said}");
        }
    }
}
