//! The keygen ceremony — the one moment that decides whether recovery works.
//!
//! 1. generate the recovery identity with `age-keygen` into a Zeroizing
//!    buffer — never written to disk, displayed once (step 4). It comes
//!    first, so a refusal leaves nothing behind: from age 1.4.0 on, whose
//!    age-keygen makes post-quantum identities, no new key is made at all,
//!    `--no-recovery` or not (`age_cmd::pq_new_key_refusal`);
//! 2. create the key dir 0700 BEFORE the plugin runs (age-plugin-se keygen
//!    into a missing dir prints "Public key: …", exits 0, and writes NOTHING
//!    — the SE key would be permanently unrecoverable);
//! 3. run `age-plugin-se keygen`, then POST-VERIFY the identity file;
//! 4. show the recovery identity; paste-back via /dev/tty (echo off, 3
//!    attempts) proves it was saved;
//! 5. self-test USES THE PASTED STRING (via `age-keygen -y` and a probe
//!    decrypt through a FIFO) — proving the saved bytes actually decrypt;
//! 6. atomically commit identity.txt / recipients.txt / meta.toml.
use crate::age_cmd::{effective_path, pq_new_key_refusal, pq_new_recovery_refusal, AgeTool};
use crate::bail;
use crate::errors::{CliError, Result};
use crate::store::{validate_identity_file, validate_key_name, write_atomic, KeyMeta, Keystore};
use std::fs;
use std::io::Write;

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

/// Shared preflight for keygen and restore, after [`validate_new_key`] and
/// the post-quantum refusal: existing-key refusal, plugin discovery.
fn preflight_new_key(store: &Keystore, name: &str) -> Result<std::path::PathBuf> {
    if store.key_exists(name) {
        bail!(
            "key {name:?} already exists — keys are never replaced in place; pick a new name \
             (or `ai-env keys forget {name}` first, which orphans the old enclave key forever)"
        );
    }
    find_plugin().ok_or_else(|| {
        CliError::AuthUnavailable(
            "age-plugin-se is not installed — run: brew install age-plugin-se".into(),
        )
    })
}

/// Create the key dir (0700, FIRST — the plugin writes nothing yet exits 0
/// into a missing dir) and the SE identity, with full post-verification.
/// Returns the SE public recipient. Removes the dir on failure.
fn create_se_identity(
    store: &Keystore,
    plugin: &std::path::Path,
    name: &str,
    access_control: &str,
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
        let out = crate::age_cmd::tool_cmd(plugin)
            .arg("keygen")
            .arg(format!("--access-control={access_control}"))
            .arg("--recipient-type=tag")
            .arg("-o")
            .arg(&identity_path)
            .output()
            .map_err(|e| CliError::Msg(format!("cannot run age-plugin-se: {e}")))?;
        if !out.status.success() {
            bail!(
                "age-plugin-se keygen failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let plugin_stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let plugin_stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let printed_pub = plugin_stdout
            .lines()
            .chain(plugin_stderr.lines())
            .find_map(|l| l.split("ublic key:").nth(1).map(str::trim).map(str::to_owned))
            .filter(|s| s.starts_with("age1tag1"));

        // Post-verify: file exists, exactly one SE identity, zero software
        // keys, and the file's comment matches what the plugin printed.
        validate_identity_file(&identity_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600))?;
        }
        let identity_text = fs::read_to_string(&identity_path)?;
        let file_pub = identity_text
            .lines()
            .find_map(|l| l.split("ublic key:").nth(1).map(str::trim).map(str::to_owned))
            .filter(|s| s.starts_with("age1tag1"))
            .ok_or_else(|| {
                CliError::Msg("identity file has no `# public key: age1tag1…` comment".into())
            })?;
        if let Some(printed) = &printed_pub {
            if printed != &file_pub {
                bail!(
                    "plugin printed public key {printed} but the file says {file_pub} — aborting"
                );
            }
        }
        ai_env_age::decode_recipient(&file_pub)
            .map_err(|e| CliError::Msg(format!("plugin produced an undecodable recipient: {e}")))?;
        Ok(file_pub)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&key_dir);
    }
    result
}

pub fn keygen(store: &Keystore, age: &AgeTool, opts: &KeygenOpts) -> Result<()> {
    validate_new_key(&opts.name, &opts.access_control, opts.strongbox_entry.as_deref())?;
    // 1. From age 1.4.0 on no new key, with or without a recovery identity:
    // refused before the existing-name and plugin checks, whose advice could
    // not lead to one. Otherwise the recovery identity comes before the
    // enclave key, so a failure here leaves nothing behind.
    if age.keygen_makes_pq() {
        return Err(pq_new_key_refusal());
    }
    let plugin = preflight_new_key(store, &opts.name)?;
    let recovery =
        if opts.no_recovery { None } else { Some(age.keygen_x25519(pq_new_key_refusal)?) };
    let key_dir = store.key_dir(&opts.name);
    let file_pub = create_se_identity(store, &plugin, &opts.name, &opts.access_control)?;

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
    };

    // 4–5. Recovery identity ceremony. Any failure from here on must remove
    // the half-created key dir — otherwise an identity.txt without
    // recipients/meta lingers, referencing an orphaned enclave key.
    let ceremony_result = run_recovery_ceremony(
        store,
        age,
        opts,
        recovery,
        &file_pub,
        &mut recipients,
        &mut meta,
    );
    if let Err(e) = ceremony_result {
        let _ = fs::remove_dir_all(&key_dir);
        return Err(e);
    }

    // 6. Atomic commit.
    write_atomic(&store.recipients_path(&opts.name), recipients.as_bytes())?;
    store.save_meta(&opts.name, &meta)?;
    if store.default_key().is_none() {
        store.set_default(&opts.name)?;
    }

    outprint(&format!(
        "created key {:?} (access control: {})\n  keystore : {}\n  recipient: {}\n",
        opts.name,
        opts.access_control,
        store.key_dir(&opts.name).display(),
        file_pub,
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
/// When the key ALREADY exists and `--rekey` is given, no key is created:
/// the paste is verified against the stored recovery recipient and only the
/// sweep runs — this is what the exit-4 advice tells users to do.
pub fn restore(store: &Keystore, age: &AgeTool, opts: &RestoreOpts) -> Result<()> {
    // Catch a typo'd --rekey directory BEFORE any paste or key creation.
    if let Some(dir) = &opts.rekey {
        if !dir.is_dir() {
            bail!("--rekey {}: not a readable directory", dir.display());
        }
    }
    if store.key_exists(&opts.name) && opts.rekey.is_some() && !opts.new_recovery {
        return sweep_only(store, age, opts);
    }

    validate_new_key(&opts.name, &opts.access_control, opts.strongbox_entry.as_deref())?;
    // --new-recovery makes a recovery identity, as keygen does: refused from
    // age 1.4.0 on before the existing-name and plugin checks, and otherwise
    // made before the old identity is asked for and before any enclave key.
    if opts.new_recovery && age.keygen_makes_pq() {
        return Err(pq_new_recovery_refusal());
    }
    let plugin = preflight_new_key(store, &opts.name)?;
    let fresh =
        if opts.new_recovery { Some(age.keygen_x25519(pq_new_recovery_refusal)?) } else { None };

    // Obtain + verify the recovery identity BEFORE creating anything — a bad
    // paste must leave the keystore untouched. The paste proves possession,
    // which is exactly what the keygen ceremony's paste-back verifies. With
    // --new-recovery the OLD identity is only needed to drive the --rekey
    // sweep (it is never stored).
    let mut pasted = Zeroizing::new(String::new());
    let mut recovery_recipient = String::new();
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
                // A recovery identity of this ai-env is X25519. A post-quantum
                // one (age 1.4.0's age-keygen) could share no file with the
                // classic enclave key: refused before that key exists.
                Ok(recipient) if !is_x25519_recipient(&recipient) => {
                    bail!(
                        "the pasted identity is not a classic X25519 one (AGE-SECRET-KEY-1…): \
                         post-quantum identities (AGE-SECRET-KEY-PQ-1…) cannot be recovery \
                         identities of this ai-env yet — nothing was created"
                    );
                }
                Ok(recipient) => {
                    recovery_recipient = recipient;
                    pasted = line;
                    verified = true;
                    break;
                }
                Err(_) => tty_print("that is not a valid AGE-SECRET-KEY line\n"),
            }
        }
        if !verified {
            bail!("no valid recovery identity provided — nothing was created");
        }
    }

    // New SE key (the paste is settled; from here failures clean up).
    let key_dir = store.key_dir(&opts.name);
    let file_pub = create_se_identity(store, &plugin, &opts.name, &opts.access_control)?;

    let commit_result = (|| -> Result<()> {
        let mut recipients = format!(
            "# ai-env key {name}  (restored {date})\n# Secure Enclave (daily, Touch ID):\n{file_pub}\n",
            name = opts.name,
            date = today_string(),
        );
        let mut meta = KeyMeta {
            created: today_string(),
            access_control: opts.access_control.clone(),
            recovery_recipient: None,
            strongbox_entry: None,
            recovery_verified: None,
        };

        if opts.new_recovery {
            // Full fresh ceremony (compromise-suspected restores).
            let kopts = KeygenOpts {
                name: opts.name.clone(),
                access_control: opts.access_control.clone(),
                strongbox_entry: opts.strongbox_entry.clone(),
                no_recovery: false,
            };
            run_recovery_ceremony(
                store,
                age,
                &kopts,
                fresh,
                &file_pub,
                &mut recipients,
                &mut meta,
            )?;
        } else {
            let entry_name = opts
                .strongbox_entry
                .clone()
                .unwrap_or_else(|| format!("ai-env: {} recovery", opts.name));
            recipients
                .push_str(&format!("# recovery (Strongbox: {entry_name}):\n{recovery_recipient}\n"));
            meta.recovery_recipient = Some(recovery_recipient.clone());
            meta.strongbox_entry = Some(entry_name);
            meta.recovery_verified = Some(today_string());
        }

        write_atomic(&store.recipients_path(&opts.name), recipients.as_bytes())?;
        store.save_meta(&opts.name, &meta)?;

        // Self-test: a probe encrypted to the NEW recipients must open with
        // the pasted identity (skipped for --new-recovery: its own ceremony
        // already self-tested the fresh identity).
        if !opts.new_recovery {
            let probe = b"ai-env restore self-test";
            let ct = age.encrypt(&store.recipients_path(&opts.name), probe)?;
            let pt = age.decrypt_with_identity_string(&pasted, &ct)?;
            if &**pt != probe {
                bail!("self-test failed: the pasted identity does not decrypt the probe");
            }
        }
        Ok(())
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
        file_pub,
    ))?;

    if let Some(dir) = &opts.rekey {
        // In --new-recovery mode this sweeps with the OLD pasted identity
        // (the only one that opens the existing files); it was never stored.
        run_sweep(store, age, dir, &pasted, &opts.name)?;
    } else {
        outprint(
            "run with --rekey DIR (or re-run: ai-env keys restore … --rekey . — the key \
             stays, only the files are re-encrypted) so Touch ID opens them again\n",
        )?;
    }
    Ok(())
}

/// `keys restore NAME --rekey DIR` on an EXISTING key: verify the paste
/// against the stored recovery recipient, then only re-encrypt — the working
/// remedy for exit 4 after a restore that skipped the sweep.
fn sweep_only(store: &Keystore, age: &AgeTool, opts: &RestoreOpts) -> Result<()> {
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
        "key {:?} already exists — sweep-only mode (no new key will be created)\n",
        opts.name
    ))?;

    let mut pasted = Zeroizing::new(String::new());
    let mut verified = false;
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
                verified = true;
                break;
            }
            Ok(derived) => bail!(
                "that identity derives recipient {derived}, but key {:?} expects {expected} \
                 — WRONG RECOVERY KEY (nothing was changed)",
                opts.name
            ),
            Err(_) => tty_print("that is not a valid AGE-SECRET-KEY line\n"),
        }
    }
    if !verified {
        bail!("no valid recovery identity provided — nothing was changed");
    }
    // Possession + match against the stored recipient IS the quarterly drill.
    meta.recovery_verified = Some(today_string());
    store.save_meta(&opts.name, &meta)?;

    let dir = opts.rekey.as_deref().expect("sweep_only requires --rekey");
    run_sweep(store, age, dir, &pasted, &opts.name)
}

/// Run the software-identity sweep and report: loud when the identity opened
/// nothing (a wrong-but-valid paste must not look like success) and failing
/// when files could not be re-encrypted.
fn run_sweep(
    store: &Keystore,
    age: &AgeTool,
    dir: &std::path::Path,
    pasted: &Zeroizing<String>,
    name: &str,
) -> Result<()> {
    let (done, skipped, failed) = crate::commands::restore_rekey_sweep(store, age, dir, pasted, name)?;
    if done == 0 && skipped == 0 && failed == 0 {
        outprint(&format!("no ai-env containers found under {}\n", dir.display()))?;
        return Ok(());
    }
    outprint(&format!(
        "re-encrypted {done} file(s) to key {name:?} ({skipped} skipped, {failed} failed)\n"
    ))?;
    if done == 0 && skipped > 0 {
        outprint(&format!(
            "WARNING: the pasted identity opened NONE of the {skipped} container(s) under \
             {} — it is likely a DIFFERENT key's recovery identity. Check the Strongbox \
             entry; the files remain encrypted to the old key.\n",
            dir.display()
        ))?;
    }
    if failed > 0 {
        bail!(
            "{failed} file(s) could not be re-encrypted — fix the cause above and re-run: \
             ai-env keys restore {name} --rekey {}",
            dir.display()
        );
    }
    Ok(())
}

/// Steps 4–5 with `recovery`, the identity step 1 generated (`None`: the key
/// has no recovery identity, `--no-recovery`).
fn run_recovery_ceremony(
    _store: &Keystore,
    age: &AgeTool,
    opts: &KeygenOpts,
    recovery: Option<(Zeroizing<String>, String)>,
    _file_pub: &str,
    recipients: &mut String,
    meta: &mut KeyMeta,
) -> Result<()> {
    if let Some((secret, recipient)) = recovery {
        let entry_name = opts
            .strongbox_entry
            .clone()
            .unwrap_or_else(|| format!("ai-env: {} recovery", opts.name));

        // The shown text holds the secret too: wiped like it.
        outprint(&Zeroizing::new(format!(
            "\n════════════════ RECOVERY IDENTITY for key {:?} ════════════════\n\
             \n\
                 {}\n\
             \n\
               1. Create a Strongbox entry named:  {}\n\
               2. Paste the AGE-SECRET-KEY line above into it and SAVE.\n\
               3. Optionally print it and store the sheet outside this room.\n\
             \n\
               ai-env does NOT store this key anywhere. This is the ONLY time it\n\
               is shown. Without it, this key's files die with this Mac.\n\
             ══════════════════════════════════════════════════════════════════\n\n",
            opts.name,
            &**secret,
            entry_name,
        )))?;

        // Paste-back: proves the secret survived the trip to Strongbox.
        let mut verified = false;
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
                        verified = true;
                        break;
                    }
                    tty_print("self-test decrypt failed — paste the exact AGE-SECRET-KEY line\n");
                }
                Ok(_) => tty_print("that identity does not match the one shown above\n"),
                Err(_) => tty_print("that is not a valid AGE-SECRET-KEY line\n"),
            }
        }
        if !verified {
            bail!("recovery identity was not verified — key NOT created (nothing to lose yet)");
        }

        recipients.push_str(&format!("# recovery (Strongbox: {entry_name}):\n{recipient}\n"));
        meta.recovery_recipient = Some(recipient);
        meta.strongbox_entry = Some(entry_name);
        meta.recovery_verified = Some(today_string());
    } else {
        outprint(&format!(
            "WARNING: key {:?} has NO recovery identity. If this Mac's Secure Enclave dies \
             (theft, logic-board repair, erase-and-install), every file encrypted to this key \
             is permanently unrecoverable. Encrypting with it requires --force.\n",
            opts.name
        ))?;
    }
    Ok(())
}

/// Is `recipient` (what `age-keygen -y` derived from a pasted identity) a
/// native X25519 `age1…` one, as every recovery identity of this ai-env is?
/// age 1.4.0 derives `age1pq1…` from a post-quantum identity.
fn is_x25519_recipient(recipient: &str) -> bool {
    matches!(ai_env_age::decode_recipient(recipient), Ok(ai_env_age::Recipient::X25519(_)))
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

/// Read one '\n'-terminated line byte-wise into Zeroizing storage. No
/// BufReader: nothing buffers the secret outside the returned wrapper, and
/// nothing past the newline is consumed. The one-byte read buffer is
/// Zeroizing too, so its wipe cannot be optimised away.
fn read_secret_line(f: &mut fs::File) -> Result<Zeroizing<String>> {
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
fn tty_print(s: &str) {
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
    // Automation/tests: force the piped-stdin path (never used interactively).
    if std::env::var("AI_ENV_PASTE_STDIN").as_deref() == Ok("1") {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            eprint!("{prompt}");
            return read_secret_line(&mut stdin_file()?);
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
                return read_secret_line(&mut stdin_file()?);
            }
            return Err(CliError::Msg(
                "no terminal available for the paste step — run interactively \
                 (or use --no-recovery for a throwaway key)"
                    .into(),
            ));
        }
    };
    read_echo_off(tty, prompt)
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
        return read_secret_line(&mut stdin_file()?);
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
    read_echo_off(tty, prompt)
}

/// Does [`read_secret_tty_only`] read stdin instead of `/dev/tty`? Only in a
/// debug build (`debug`), with `AI_ENV_PASTE_STDIN` exactly `1` (`knob`) and
/// a stdin that is not a terminal.
fn tty_only_reads_stdin(debug: bool, knob: Option<&str>, stdin_is_terminal: bool) -> bool {
    debug && knob == Some("1") && !stdin_is_terminal
}

/// The prompt on `tty`, then one line read from it with echo off; on the way
/// out the terminal is restored and every unread byte of input is flushed
/// (`TCSAFLUSH`), so the rest of a multi-line paste never reaches the shell.
fn read_echo_off(mut tty: fs::File, prompt: &str) -> Result<Zeroizing<String>> {
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    use std::os::fd::AsRawFd;
    let fd = tty.as_raw_fd();

    /// RAII echo restore: runs on normal return AND on unwind, so a panic
    /// mid-read does not leave the user's terminal with echo disabled.
    /// TCSAFLUSH also discards all unread tty input on the way out, so
    /// leftover pasted lines can never reach the shell.
    /// (A default-action SIGINT still bypasses this — shells reset echo on
    /// the next prompt in practice.)
    struct EchoGuard {
        fd: i32,
        saved: libc::termios,
        active: bool,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.active {
                // SAFETY: restoring termios state we captured on a valid fd.
                unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.saved) };
            }
        }
    }

    // SAFETY: plain termios calls on a valid fd we own.
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    let have_termios = unsafe { libc::tcgetattr(fd, &mut term) } == 0;
    let guard = EchoGuard { fd, saved: term, active: have_termios };
    if have_termios {
        term.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) };
    }
    let read_result = read_secret_line(&mut tty);
    drop(guard); // restore echo + flush queued paste leftovers
    if !have_termios {
        // No termios on this tty: still drop any queued paste leftovers.
        // SAFETY: plain tcflush on a valid fd we own.
        unsafe { libc::tcflush(fd, libc::TCIFLUSH) };
    }
    let _ = tty.write_all(b"\n");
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

    /// C1: `keys restore` takes a pasted identity only when `age-keygen -y`
    /// derives an X25519 `age1…` recipient from it: not the `age1pq1…` one
    /// age 1.4.0 derives from a post-quantum identity, nor an enclave
    /// recipient or anything undecodable. The recipients are stand-ins made
    /// when the test runs (`crate::age_material`): this only decodes them.
    #[test]
    fn only_an_x25519_recipient_comes_from_a_recovery_identity() {
        use crate::age_material::{pq_recipient, stand_in_point, tag_recipient, x25519_recipient};
        let x25519 = x25519_recipient();
        assert!(is_x25519_recipient(&x25519), "{x25519}");
        let pq = pq_recipient();
        assert!(pq.starts_with("age1pq1") && pq.len() > 1900, "{pq}");
        let tag = tag_recipient(&stand_in_point());
        let truncated = &x25519[..x25519.len() - 1];
        for other in [pq.as_str(), tag.as_str(), truncated, "age1pq1", ""] {
            assert!(!is_x25519_recipient(other), "{other}");
        }
    }
}
