//! Real-binary Secure Enclave tests: a new key, `keys restore`, `keys rotate`
//! and `keys add-recipient`. Ignored by default:
//!
//! ```sh
//! AI_ENV_SE_TESTS=1 cargo test -p ai-env-cli -- --ignored
//! ```
//!
//! Fully automated: keys use `--access-control=none` (no Touch ID prompts), the
//! ceremony runs on a pseudo-terminal, and the restore paste is fed via the
//! documented `AI_ENV_PASTE_STDIN=1` automation path. Every key is made for the
//! test, in a keystore of its own. Needs macOS 26 and the real `age` and
//! `age-keygen` (1.4.0) and `age-plugin-se` (0.3.0), or newer, on PATH — cannot
//! run in CI (physical SEP required).
#![cfg(unix)]

#[path = "common/pty.rs"]
mod pty;

use pty::Pty;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn enabled() -> bool {
    if std::env::var("AI_ENV_SE_TESTS").as_deref() == Ok("1") {
        true
    } else {
        eprintln!("set AI_ENV_SE_TESTS=1 to run Secure Enclave hardware tests");
        false
    }
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ai-env"))
}

fn ai_env(keystore: &Path, work: &Path, args: &[&str], stdin_text: Option<&str>) -> std::process::Output {
    let mut cmd = Command::new(bin());
    cmd.current_dir(work)
        .env("AI_ENV_DIR", keystore)
        .env("AI_ENV_PASTE_STDIN", "1")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match stdin_text {
        Some(text) => {
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            child.wait_with_output().unwrap()
        }
        None => {
            cmd.stdin(Stdio::null());
            cmd.output().unwrap()
        }
    }
}

fn assert_ok(out: &std::process::Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed (exit {:?})\nstderr: {}\nstdout: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
}

/// A fresh software identity (`-pq`, or `-pq=false` for a classic one) and its
/// public recipient.
fn age_keygen(kind: &str) -> (String, String) {
    let out = Command::new("age-keygen").arg(kind).output().expect("age-keygen on PATH");
    let text = String::from_utf8(out.stdout).unwrap();
    let identity = text.lines().find(|l| l.starts_with("AGE-SECRET-KEY-")).expect("identity line");
    let recipient = text.lines().find_map(|l| l.strip_prefix("# public key: ")).expect("its recipient");
    (identity.to_string(), recipient.to_string())
}

/// `ai-env ARGS`, which must succeed: its stdout.
fn said(keystore: &Path, work: &Path, args: &[&str]) -> String {
    let out = ai_env(keystore, work, args, None);
    assert_ok(&out, &args.join(" "));
    String::from_utf8(out.stdout).unwrap()
}

/// A post-quantum key from its ceremony on, with nothing faked: the enclave key
/// `--pq` makes, a file that age seals to it and to the recovery identity,
/// found by ai-env-age's tag, opened by the enclave through the plugin and by
/// the recovery identity alone. The same enclave key has a classic public key
/// too (the `age1tag1…` line of its identity file): a file age seals to that
/// one is found and opened as well.
#[test]
#[ignore = "needs a physical Secure Enclave + age binaries; set AI_ENV_SE_TESTS=1"]
fn a_post_quantum_key_opens_its_files_in_the_enclave_and_with_its_recovery_identity() {
    if !enabled() {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mut keygen = Command::new(bin());
    keygen.current_dir(work.path()).env("AI_ENV_DIR", &keystore).args(["keygen", "k1", "--access-control=none"]);
    let (identity, _) = Pty::start(keygen).ceremony();
    let run = |args: &[&str]| said(&keystore, work.path(), args);
    assert!(run(&["keys", "list"]).contains(" post-quantum "), "the kind of k1");

    let plain = "PQ=both-halves\n";
    fs::write(work.path().join("mine.env"), plain).unwrap();
    run(&["encrypt", "mine.env", "-k", "k1"]);
    let info: serde_json::Value = serde_json::from_str(&run(&["info", "mine.env", "--json"])).unwrap();
    let types: Vec<_> = info["stanzas"].as_array().unwrap().iter().map(|s| s["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["mlkem768p256tagv2", "mlkem768x25519"], "what age sealed it to");
    assert_eq!(run(&["which", "mine.env"]).trim(), "k1", "found by its tag");
    assert_eq!(run(&["show", "mine.env"]), plain, "opened in the enclave");
    let recovery = work.path().join("recovery.txt");
    fs::write(&recovery, format!("{identity}\n")).unwrap();
    let by_recovery = ["show", "mine.env", "-i", recovery.to_str().unwrap()];
    assert_eq!(run(&by_recovery), plain, "opened with the recovery identity");
    run(&["rekey", ".", "--yes"]);
    assert_eq!((run(&["show", "mine.env"]).as_str(), run(&by_recovery).as_str()), (plain, plain), "after a rekey");

    let public = fs::read_to_string(keystore.join("keys/k1/identity.txt")).unwrap();
    let classic = public.lines().find_map(|l| l.strip_prefix("# public key: ")).expect("its classic public key");
    assert!(classic.starts_with("age1tag1"), "{classic}");
    let half = work.path().join("half.env");
    fs::write(&half, "HALF=classic\n").unwrap();
    let sealed = Command::new("age").args(["-r", classic]).arg(&half).output().expect("age on PATH");
    assert!(sealed.status.success(), "{}", String::from_utf8_lossy(&sealed.stderr));
    fs::write(&half, ai_env_cli::container::write(&sealed.stdout)).unwrap();
    assert_eq!(run(&["which", "half.env"]).trim(), "k1", "found by its classic half's tag");
    assert_eq!(run(&["show", "half.env"]), "HALF=classic\n", "opened in the enclave");
}

/// A classic recovery identity brings a classic pair back, on this Mac's
/// enclave too: its files are sealed, found and opened as before.
#[test]
#[ignore = "needs a physical Secure Enclave + age binaries; set AI_ENV_SE_TESTS=1"]
fn a_classic_recovery_identity_restores_a_classic_key() {
    if !enabled() {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let (identity, recipient) = age_keygen("-pq=false");
    let restore = ["keys", "restore", "old", "--access-control=none"];
    assert_ok(&ai_env(&keystore, work.path(), &restore, Some(&format!("{identity}\n"))), "keys restore");
    let recipients = fs::read_to_string(keystore.join("keys/old/recipients.txt")).unwrap();
    let recipients: Vec<&str> = recipients.lines().filter(|l| !l.starts_with('#')).collect();
    assert!(recipients.len() == 2 && recipients[0].starts_with("age1tag1"), "{recipients:?}");
    assert_eq!(recipients[1], recipient);

    let run = |args: &[&str]| said(&keystore, work.path(), args);
    assert!(run(&["keys", "list"]).contains(" classic "), "the kind of old");
    let plain = "KIND=classic\n";
    fs::write(work.path().join("mine.env"), plain).unwrap();
    run(&["encrypt", "mine.env", "-k", "old"]);
    assert_eq!(run(&["which", "mine.env"]).trim(), "old");
    assert_eq!(run(&["show", "mine.env"]), plain, "opened in the enclave");
    let recovery = work.path().join("recovery.txt");
    fs::write(&recovery, format!("{identity}\n")).unwrap();
    assert_eq!(run(&["show", "mine.env", "-i", recovery.to_str().unwrap()]), plain, "opened with the recovery identity");
}

/// `keys rotate` with nothing faked: a classic key's files open in the enclave
/// with the new post-quantum pair, and no longer with the old key. One that
/// turns up later is taken over by the old enclave key (`rekey --to`), after
/// which the old key can go.
#[test]
#[ignore = "needs a physical Secure Enclave + age binaries; set AI_ENV_SE_TESTS=1"]
fn a_classic_key_is_rotated_to_a_post_quantum_one() {
    if !enabled() {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let (old, _) = age_keygen("-pq=false");
    let restore = ["keys", "restore", "mine", "--access-control=none"];
    assert_ok(&ai_env(&keystore, work.path(), &restore, Some(&format!("{old}\n"))), "keys restore");
    // `keys forget` and `keys rotate` look at the bridge's credentials: not at the owner's.
    let bridge = work.path().join("bridge");
    let run = |args: &[&str]| {
        let mut cmd = Command::new(bin());
        cmd.current_dir(work.path()).env("AI_ENV_DIR", &keystore).env("AI_ENV_BRIDGE_DIR", &bridge).args(args);
        let out = cmd.stdin(Stdio::null()).output().unwrap();
        assert_ok(&out, &args.join(" "));
        String::from_utf8(out.stdout).unwrap()
    };
    let files = ["a.env", "b.env", "late.env"];
    for name in files {
        fs::write(work.path().join(name), format!("NAME={name}\n")).unwrap();
        run(&["encrypt", name, "-k", "mine"]);
    }
    let late = work.path().join("late.env");
    let late_text = fs::read(&late).unwrap();
    fs::remove_file(&late).unwrap();

    let mut rotate = Command::new(bin());
    rotate.current_dir(work.path()).env("AI_ENV_DIR", &keystore).env("AI_ENV_BRIDGE_DIR", &bridge);
    rotate.args(["keys", "rotate", "mine", "--rekey", "."]);
    let mut term = Pty::start(rotate);
    term.paste("has now (attempt 1/3): ", &old);
    let (new, shown) = term.ceremony();
    assert!(shown.contains("key \"mine\" is post-quantum now"), "its enclave key opened a file");
    fs::write(&late, late_text).unwrap();
    assert_eq!(run(&["which", "late.env"]).trim(), "mine-classic");
    assert_eq!(run(&["show", "late.env"]), "NAME=late.env\n", "opened by the old enclave key");
    run(&["rekey", ".", "--to", "mine"]);
    let recovery = work.path().join("recovery.txt");
    fs::write(&recovery, format!("{new}\n")).unwrap();
    for name in files {
        let plain = format!("NAME={name}\n");
        assert_eq!(run(&["which", name]).trim(), "mine");
        assert_eq!(run(&["show", name]), plain, "opened in the enclave");
        assert_eq!(run(&["show", name, "-i", recovery.to_str().unwrap()]), plain, "opened with the new recovery identity");
        let out = ai_env(&keystore, work.path(), &["show", name, "-k", "mine-classic"], None);
        assert!(!out.status.success(), "{name} still opens with the old key");
    }
    run(&["keys", "forget", "mine-classic", "--yes"]);
    assert!(!keystore.join("keys/mine-classic").exists());
}

#[test]
#[ignore = "needs a physical Secure Enclave + age binaries; set AI_ENV_SE_TESTS=1"]
fn restore_roundtrip_with_rekey_sweep() {
    if !enabled() {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");

    // A real recovery identity we control (stand-in for the Strongbox entry).
    let (identity_line, recipient) = age_keygen("-pq");

    // Key k1 (no prompt policy, no ceremony) + hand-added recovery recipient —
    // simulating a normal key whose recovery half lives in Strongbox.
    assert_ok(
        &ai_env(&keystore, work.path(), &["keygen", "k1", "--access-control=none", "--no-recovery"], None),
        "keygen k1",
    );
    let recipients_path = keystore.join("keys/k1/recipients.txt");
    let mut recipients = fs::read_to_string(&recipients_path).unwrap();
    recipients.push_str(&format!("{recipient}\n"));
    fs::write(&recipients_path, recipients).unwrap();

    // Foreign key k2 and two files: mine.env (k1) and other.env (k2).
    assert_ok(
        &ai_env(&keystore, work.path(), &["keygen", "k2", "--access-control=none", "--no-recovery"], None),
        "keygen k2",
    );
    fs::write(work.path().join("mine.env"), "TEST5=hello-restore\n").unwrap();
    fs::write(work.path().join("other.env"), "OTHER=1\n").unwrap();
    assert_ok(&ai_env(&keystore, work.path(), &["encrypt", "mine.env", "-k", "k1", "--force"], None), "encrypt mine");
    assert_ok(&ai_env(&keystore, work.path(), &["encrypt", "other.env", "-k", "k2", "--force"], None), "encrypt other");
    let other_before = fs::read(work.path().join("other.env")).unwrap();

    // Forget k1 — the situation this feature exists for.
    assert_ok(&ai_env(&keystore, work.path(), &["keys", "forget", "k1", "--yes"], None), "forget");
    let out = ai_env(&keystore, work.path(), &["which", "mine.env"], None);
    assert_eq!(out.status.code(), Some(4), "mine.env unopenable after forget");

    // Restore with the sweep: one paste, zero prompts.
    assert_ok(
        &ai_env(
            &keystore,
            work.path(),
            &["keys", "restore", "k1", "--access-control=none", "--rekey", "."],
            Some(&format!("{identity_line}\n")),
        ),
        "keys restore",
    );

    // mine.env is now addressed to the NEW k1 key…
    let out = ai_env(&keystore, work.path(), &["which", "mine.env"], None);
    assert_ok(&out, "which mine.env");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "k1");
    let out = ai_env(&keystore, work.path(), &["show", "mine.env"], None);
    assert_ok(&out, "show mine.env via new SE key");
    assert!(String::from_utf8_lossy(&out.stdout).contains("TEST5=hello-restore"));

    // …and the foreign file was skipped, byte-identical.
    assert_eq!(fs::read(work.path().join("other.env")).unwrap(), other_before);
    let out = ai_env(&keystore, work.path(), &["which", "other.env"], None);
    assert_ok(&out, "which other.env");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "k2");

    // Sweep-only mode (v5.2): the key exists now, so the SAME command
    // verifies the paste against the stored recovery recipient and only
    // re-encrypts — no new key.
    let out = ai_env(
        &keystore,
        work.path(),
        &["keys", "restore", "k1", "--rekey", "."],
        Some(&format!("{identity_line}\n")),
    );
    assert_ok(&out, "sweep-only restore");
    assert!(String::from_utf8_lossy(&out.stdout).contains("sweep-only"));
    let out = ai_env(&keystore, work.path(), &["show", "mine.env"], None);
    assert_ok(&out, "show mine.env after sweep-only restore");
}

#[test]
#[ignore = "needs a physical Secure Enclave + age binaries; set AI_ENV_SE_TESTS=1"]
fn add_recipient_with_rekey_grants_access() {
    if !enabled() {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");

    assert_ok(
        &ai_env(&keystore, work.path(), &["keygen", "k1", "--access-control=none", "--no-recovery"], None),
        "keygen k1",
    );
    assert_ok(
        &ai_env(&keystore, work.path(), &["keygen", "k2", "--access-control=none", "--no-recovery"], None),
        "keygen k2",
    );
    fs::write(work.path().join("mine.env"), "SRV=payload\n").unwrap();
    fs::write(work.path().join("other.env"), "OTHER=1\n").unwrap();
    assert_ok(&ai_env(&keystore, work.path(), &["encrypt", "mine.env", "-k", "k1", "--force"], None), "encrypt mine");
    assert_ok(&ai_env(&keystore, work.path(), &["encrypt", "other.env", "-k", "k2", "--force"], None), "encrypt other");
    let other_before = fs::read(work.path().join("other.env")).unwrap();

    // A "server" identity whose public half we grant access to.
    let (identity, recipient) = age_keygen("-pq");
    let identity_file = work.path().join("server.key");
    fs::write(&identity_file, format!("{identity}\n")).unwrap();

    // Grant + sweep (k1 files only; zero prompts with policy none).
    assert_ok(
        &ai_env(
            &keystore,
            work.path(),
            &["keys", "add-recipient", "k1", &recipient, "--label", "server", "--rekey", ".", "--yes"],
            None,
        ),
        "add-recipient --rekey",
    );

    // The server identity now opens mine.env…
    let out = ai_env(
        &keystore,
        work.path(),
        &["show", "mine.env", "-i", identity_file.to_str().unwrap()],
        None,
    );
    assert_ok(&out, "show via server identity");
    assert!(String::from_utf8_lossy(&out.stdout).contains("SRV=payload"));

    // …k1's own key still opens it, and k2's file was untouched.
    let out = ai_env(&keystore, work.path(), &["show", "mine.env"], None);
    assert_ok(&out, "show via k1");
    assert_eq!(fs::read(work.path().join("other.env")).unwrap(), other_before);
}
