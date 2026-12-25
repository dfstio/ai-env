//! Integration tests against the real `ai-env` binary with a FAKE `age` on
//! PATH that records its argv. These enforce the security invariants:
//!  * EXACTLY ONE `-i` per decrypt invocation (age tries native identities
//!    first — two identities could silently bypass Touch ID)
//!  * no secret material in argv
//!  * exit 4 / exit 6 are decided WITHOUT spawning age
//!
//! Every recipient, identity and age file they use is made when they run
//! (tests/common/age_material.rs): none is committed.
#[path = "common/age_material.rs"]
mod age_material;

use age_material::{
    age_file, bech32, mlkem768p256tagv2_stanza, mlkem768x25519_stanza, p256tag_stanza, p256tagv2_stanza,
    pq_recipient, stand_in_identity, stand_in_point, tag_recipient, tagpq_recipient, x25519_recipient,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_BIN_EXE_ai-env"));
    if !p.exists() {
        p = PathBuf::from("target/debug/ai-env");
    }
    p
}

struct Shim {
    dir: tempfile::TempDir,
    /// The enclave key the fake `age-plugin-se keygen` makes (a stand-in, per
    /// shim): its point and its `age1tag1…` recipient.
    se_point: [u8; 33],
    se_rec: String,
    /// The recovery identity the fake `age-keygen` makes (a stand-in, per
    /// shim), what a ceremony's paste-back must be; and the `age1…`
    /// recipient the fake `age-keygen -y` derives from any classic identity.
    x_identity: String,
    x_rec: String,
}

impl Shim {
    /// A fake `age`/`age-keygen`/`age-plugin-se` that records argv and emits
    /// canned but structurally-correct output:
    /// * `age --version` -> v1.3.2; otherwise echoes stdin (so an encrypt or
    ///   decrypt round-trips bytes unchanged). Failure switches:
    ///   AI_ENV_SHIM_FAIL_DECRYPT=1 / AI_ENV_SHIM_FAIL_ENCRYPT=1 fail that
    ///   mode outright, and a decrypt whose stdin contains AI_ENV_SHIM_FAIL
    ///   fails per-file (encrypt=cat, so a container's "ciphertext" IS its
    ///   plaintext and can carry the marker);
    /// * `age-keygen` -> a canned identity file (`x_identity`); `age-keygen
    ///   -y` derives the shim's X25519 recipient (`x_rec`), REJECTING input
    ///   that is not an AGE-SECRET-KEY-1 line (like the real tool);
    /// * `age-plugin-se keygen ... -o PATH` -> writes a plausible identity
    ///   file whose `# public key:` comment matches the printed recipient
    ///   (`se_rec`, a decodable `age1tag1…` one).
    ///
    /// Its keys are stand-ins made per shim (tests/common/age_material.rs):
    /// `x_identity` and `x_rec`, `se_rec`, and the post-quantum pair below.
    ///
    /// C1 knobs: AI_ENV_SHIM_AGE_VERSION replaces v1.3.2 in `age --version`
    /// and `age-keygen --version`; AI_ENV_SHIM_KEYGEN_PQ=1 makes `age-keygen`
    /// print a post-quantum identity (a stand-in), as age-keygen 1.4.0 does
    /// by default, and `age-keygen -y` derive an `age1pq1…` recipient from
    /// such an identity, as it does too.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("argv.log");
        let se_point = stand_in_point();
        let (se_rec, se_identity) = (tag_recipient(&se_point), stand_in_identity("AGE-PLUGIN-SE-1"));
        let (x_rec, x_identity) = (x25519_recipient(), stand_in_identity("AGE-SECRET-KEY-1"));
        let (pq_rec, pq_identity) = (pq_recipient(), stand_in_identity("AGE-SECRET-KEY-PQ-1"));
        for name in ["age", "age-keygen", "age-plugin-se"] {
            let path = dir.path().join(name);
            let body = match name {
                "age-keygen" => format!(
                    "#!/bin/sh\necho \"{name} $*\" >> {log}\n\
                     case \"$1\" in --version) echo \"${{AI_ENV_SHIM_AGE_VERSION:-v1.3.2}}\"; exit 0;; esac\n\
                     if [ \"$1\" = -y ]; then\n\
                       read -r line\n\
                       case \"$line\" in\n\
                         AGE-SECRET-KEY-1*) echo {x_rec}; exit 0;;\n\
                         AGE-SECRET-KEY-PQ-1*) if [ \"$AI_ENV_SHIM_KEYGEN_PQ\" = 1 ]; then echo {pq_rec}; exit 0; fi;;\n\
                       esac\n\
                       echo 'age-keygen: error: malformed secret key' >&2; exit 1\n\
                     fi\n\
                     cat > /dev/null\n\
                     if [ \"$AI_ENV_SHIM_KEYGEN_PQ\" = 1 ]; then\n\
                       printf '# created: shim\\n# public key: {pq_rec}\\n{pq_identity}\\n'; exit 0\n\
                     fi\n\
                     printf '# created: shim\\n# public key: {x_rec}\\n{x_identity}\\n'\n",
                    log = log.display()
                ),
                "age" => format!(
                    "#!/bin/sh\necho \"{name} $*\" >> {log}\n\
                     case \"$1\" in --version) echo \"${{AI_ENV_SHIM_AGE_VERSION:-v1.3.2}}\"; exit 0;; esac\n\
                     mode=e\n\
                     for a in \"$@\"; do [ \"$a\" = -d ] && mode=d; done\n\
                     if [ \"$mode\" = d ]; then\n\
                       if [ \"$AI_ENV_SHIM_FAIL_DECRYPT\" = 1 ]; then cat > /dev/null; \
                         echo 'age: error: shim decrypt failure' >&2; exit 1; fi\n\
                       t=$(mktemp); cat > \"$t\"\n\
                       if grep -aq AI_ENV_SHIM_FAIL \"$t\"; then rm -f \"$t\"; \
                         echo 'age: error: no identity matched any of the recipients' >&2; exit 1; fi\n\
                       cat \"$t\"; rm -f \"$t\"\n\
                     else\n\
                       if [ \"$AI_ENV_SHIM_FAIL_ENCRYPT\" = 1 ]; then cat > /dev/null; \
                         echo 'age: error: shim encrypt failure' >&2; exit 1; fi\n\
                       cat\n\
                     fi\n",
                    log = log.display()
                ),
                "age-plugin-se" => format!(
                    "#!/bin/sh\necho \"{name} $*\" >> {log}\n\
                     case \"$1\" in\n\
                       --version) echo v0.2.1; exit 0;;\n\
                       keygen)\n\
                         out=\"\"; prev=\"\"\n\
                         for a in \"$@\"; do [ \"$prev\" = \"-o\" ] && out=\"$a\"; prev=\"$a\"; done\n\
                         if [ -n \"$out\" ]; then\n\
                           printf '# public key: {se_rec}\\n{se_identity}\\n' > \"$out\"\n\
                         fi\n\
                         echo \"Public key: {se_rec}\"\n\
                         exit 0;;\n\
                     esac\ncat\n",
                    log = log.display()
                ),
                _ => format!(
                    "#!/bin/sh\necho \"{name} $*\" >> {log}\n\
                     case \"$1\" in --version) echo v1.3.2; exit 0;; esac\n\
                     cat\n",
                    log = log.display()
                ),
            };
            fs::write(&path, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        Self { dir, se_point, se_rec, x_identity, x_rec }
    }

    fn path_env(&self) -> String {
        format!("{}:{}", self.dir.path().display(), "/usr/bin:/bin")
    }

    fn argv_log(&self) -> String {
        fs::read_to_string(self.dir.path().join("argv.log")).unwrap_or_default()
    }
}

/// A minimal fake keystore with one key, `testkey` (the default), whose
/// recipient is a fresh stand-in: its point, to seal containers to.
fn fake_keystore(dir: &Path) -> [u8; 33] {
    let point = stand_in_point();
    let recipient = tag_recipient(&point);
    let key_dir = dir.join("keys/testkey");
    fs::create_dir_all(&key_dir).unwrap();
    fs::write(
        key_dir.join("identity.txt"),
        format!("# public key: {recipient}\n{}\n", stand_in_identity("AGE-PLUGIN-SE-1")),
    )
    .unwrap();
    fs::write(key_dir.join("recipients.txt"), format!("{recipient}\n")).unwrap();
    fs::write(
        key_dir.join("meta.toml"),
        "created = \"2026-08-30\"\naccess_control = \"none\"\n",
    )
    .unwrap();
    fs::write(dir.join("default"), "testkey").unwrap();
    point
}

/// A container around `age_file` (an age file's bytes).
fn container(age_file: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "AI_ENV=1\nAI_ENV_DATA={}\n",
        base64::engine::general_purpose::STANDARD.encode(age_file)
    )
}

/// A container sealed to `point` as age 1.3 and age-plugin-se write it: one
/// `p256tag` stanza for that recipient (testkey's, `fake_keystore`).
fn sealed_to(point: &[u8; 33]) -> String {
    container(&age_file(&[p256tag_stanza(point)]))
}

fn run_ai_env(shim: &Shim, keystore: &Path, work: &Path, args: &[&str]) -> std::process::Output {
    run_ai_env_env(shim, keystore, work, args, &[])
}

fn run_ai_env_env(
    shim: &Shim,
    keystore: &Path,
    work: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
) -> std::process::Output {
    let mut cmd = Command::new(bin());
    cmd.current_dir(work)
        .env_clear()
        .env("PATH", shim.path_env())
        .env("HOME", work)
        .env("AI_ENV_DIR", keystore)
        .args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

#[test]
fn decrypt_passes_exactly_one_identity_and_no_secrets() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mine = fake_keystore(&keystore);
    fs::write(work.path().join(".env"), sealed_to(&mine)).unwrap();

    let out = run_ai_env(&shim, &keystore, work.path(), &["show"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    let log = shim.argv_log();
    let decrypt_line = log.lines().find(|l| l.contains("-d")).expect("age -d was called");
    assert_eq!(
        decrypt_line.matches(" -i ").count(),
        1,
        "EXACTLY one -i must be passed: {decrypt_line}"
    );
    assert!(
        !log.contains("AGE-SECRET-KEY") && !log.contains("AGE-PLUGIN-SE"),
        "no secret material may appear in argv: {log}"
    );
}

#[test]
fn foreign_file_exits_4_without_spawning_age() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    // Sealed to a key NOT in the keystore.
    fs::write(work.path().join(".env"), sealed_to(&stand_in_point())).unwrap();

    let out = run_ai_env(&shim, &keystore, work.path(), &["show"]);
    assert_eq!(out.status.code(), Some(4));
    assert!(
        !shim.argv_log().lines().any(|l| l.contains("-d")),
        "age must NOT be spawned for a foreign file"
    );
}

#[test]
fn corrupt_container_exits_6_without_spawning_age() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    fs::write(work.path().join(".env"), "AI_ENV=1\nAI_ENV_DATA=@@notbase64@@\n").unwrap();

    let out = run_ai_env(&shim, &keystore, work.path(), &["show"]);
    assert_eq!(out.status.code(), Some(6));
    assert!(
        !shim.argv_log().lines().any(|l| l.contains("-d")),
        "age must NOT be spawned for a corrupt container"
    );
}

#[test]
fn plaintext_file_exits_6() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    fs::write(work.path().join(".env"), "PLAIN=1\n").unwrap();
    let out = run_ai_env(&shim, &keystore, work.path(), &["show"]);
    assert_eq!(out.status.code(), Some(6));
}

#[test]
fn which_never_spawns_age() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mine = fake_keystore(&keystore);
    fs::write(work.path().join(".env"), sealed_to(&mine)).unwrap();

    let out = run_ai_env(&shim, &keystore, work.path(), &["which"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "testkey");
    assert!(
        !shim.argv_log().lines().any(|l| l.starts_with("age ")),
        "which must not spawn age at all"
    );
}

/// C1: age 1.4.0 writes `p256tagv2` stanzas for `age1tag1…` recipients. Such
/// a file (made here as age 1.4.0 writes it: ai-env-age's tests check the
/// real age's) resolves to the key it is addressed to, beside a key it is not
/// (`testkey`, the default): `which`, and `info` in both forms, without
/// spawning age.
#[test]
fn which_and_info_resolve_a_p256tagv2_file() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let v2_point = stand_in_point();
    let v2_rec = tag_recipient(&v2_point);
    let key_dir = keystore.join("keys/v2key");
    fs::create_dir_all(&key_dir).unwrap();
    fs::write(key_dir.join("identity.txt"), format!("# public key: {v2_rec}\n{}\n", stand_in_identity("AGE-PLUGIN-SE-1"))).unwrap();
    fs::write(key_dir.join("recipients.txt"), format!("{v2_rec}\n")).unwrap();
    fs::write(key_dir.join("meta.toml"), "created = \"2026-12-22\"\naccess_control = \"none\"\n").unwrap();
    let (stanza, tag) = p256tagv2_stanza(&v2_point);
    fs::write(work.path().join(".env"), container(&age_file(&[stanza]))).unwrap();

    let out = run_ai_env(&shim, &keystore, work.path(), &["which"]);
    assert!(out.status.success(), "which: exit {:?}: {}", out.status.code(), String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "v2key");

    let out = run_ai_env(&shim, &keystore, work.path(), &["info"]);
    assert!(out.status.success(), "info: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("    [0] p256tagv2   <- your key \"v2key\" (Secure Enclave, Touch ID)\n"), "{text}");

    let out = run_ai_env(&shim, &keystore, work.path(), &["info", "--json"]);
    assert!(out.status.success(), "info --json: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["key"], "v2key", "{v}");
    let stanzas = serde_json::json!([{"type": "p256tagv2", "tag": hex::encode(tag), "matches_key": true}]);
    assert_eq!(v["stanzas"], stanzas, "{v}");
    assert!(!shim.argv_log().lines().any(|l| l.starts_with("age ")), "no age spawned: {}", shim.argv_log());
}

/// C1: post-quantum stanzas (as age 1.4.0 writes them) are named for what
/// this ai-env can say about them, and no classic key matches them: `which`
/// is exit 4 before any age runs, naming the stanza type instead of the
/// restore advice (a classic recovery identity cannot open such a file).
#[test]
fn info_names_post_quantum_stanzas_and_which_finds_no_key() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    for (kind, stanza, line) in [
        ("mlkem768p256tagv2", mlkem768p256tagv2_stanza(), "    [0] mlkem768p256tagv2  (post-quantum Secure Enclave — not supported by this ai-env yet)\n"),
        ("mlkem768x25519", mlkem768x25519_stanza(), "    [0] mlkem768x25519  (post-quantum — unlabeled by design; not supported by this ai-env yet)\n"),
    ] {
        fs::write(work.path().join(".env"), container(&age_file(&[stanza]))).unwrap();
        let out = run_ai_env(&shim, &keystore, work.path(), &["which"]);
        assert_eq!(out.status.code(), Some(4), "{kind}: {}", String::from_utf8_lossy(&out.stderr));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(&format!("sealed to post-quantum recipients ({kind})")), "{kind}: {err}");
        assert!(err.contains("ai-env decrypt -i IDENTITY_FILE") && !err.contains("keys restore"), "{kind}: {err}");
        let out = run_ai_env(&shim, &keystore, work.path(), &["info"]);
        assert!(out.status.success(), "{kind}: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(line), "{kind}: {text}");
    }
    assert!(!shim.argv_log().lines().any(|l| l.starts_with("age ")), "no age spawned: {}", shim.argv_log());
}

#[test]
fn encrypt_uses_recipients_file_and_double_dash_safety() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mine = fake_keystore(&keystore);
    // Give testkey a recovery recipient so encrypt doesn't fail closed.
    fs::write(
        keystore.join("keys/testkey/recipients.txt"),
        format!("{}\n{}\n", tag_recipient(&mine), x25519_recipient()),
    )
    .unwrap();
    fs::write(work.path().join(".env"), "SECRET=x\n").unwrap();

    // The shim echoes stdin, which is not a valid container payload — but the
    // argv log is what we're after; encrypt will fail at the container step
    // only if the fake ciphertext is empty. It isn't (echoed plaintext), so
    // the write succeeds and the payload is the echoed bytes.
    let out = run_ai_env(&shim, &keystore, work.path(), &["encrypt"]);
    let log = shim.argv_log();
    assert!(
        log.lines().any(|l| l.starts_with("age") && l.contains("-R")),
        "encrypt must use -R recipients.txt: {log} (status {:?}, stderr {})",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!log.contains("AGE-SECRET-KEY"), "no secrets in argv");
}

fn run_ai_env_stdin(
    shim: &Shim,
    keystore: &Path,
    work: &Path,
    args: &[&str],
    stdin_text: &str,
) -> std::process::Output {
    run_ai_env_stdin_env(shim, keystore, work, args, stdin_text, &[])
}

fn run_ai_env_stdin_env(
    shim: &Shim,
    keystore: &Path,
    work: &Path,
    args: &[&str],
    stdin_text: &str,
    envs: &[(&str, &str)],
) -> std::process::Output {
    use std::io::Write as _;
    let mut cmd = Command::new(bin());
    cmd.current_dir(work)
        .env_clear()
        .env("PATH", shim.path_env())
        .env("HOME", work)
        .env("AI_ENV_DIR", keystore)
        .env("AI_ENV_PASTE_STDIN", "1")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin_text.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

/// `keys restore`: one pasted identity -> new SE key, recipients.txt carries
/// both the SE recipient and the pasted identity's recipient, meta records
/// the verification — and no secret ever appears in argv.
#[test]
fn keys_restore_creates_key_from_pasted_identity() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();

    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey"],
        &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
    );
    assert!(
        out.status.success(),
        "stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    let recipients = fs::read_to_string(keystore.join("keys/rkey/recipients.txt")).unwrap();
    assert!(recipients.contains(&shim.se_rec), "SE recipient present: {recipients}");
    assert!(
        recipients.contains(&shim.x_rec),
        "recovery recipient (derived from the paste) present: {recipients}"
    );
    let meta = fs::read_to_string(keystore.join("keys/rkey/meta.toml")).unwrap();
    assert!(meta.contains("recovery_verified"), "paste counts as verification: {meta}");
    assert!(meta.contains("recovery_recipient"));

    let log = shim.argv_log();
    assert!(
        !log.contains("AGE-SECRET-KEY"),
        "the pasted identity must never reach argv: {log}"
    );
    // Self-test ran: an encrypt (-R) and a decrypt (-d -i <fifo>) happened.
    assert!(log.lines().any(|l| l.starts_with("age ") && l.contains("-R")));
    let d = log.lines().find(|l| l.contains("-d")).expect("self-test decrypt ran");
    assert_eq!(d.matches(" -i ").count(), 1, "exactly one -i in the self-test: {d}");
}

#[test]
fn restore_refuses_existing_key_name() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "testkey"],
        &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
}

/// A bad paste (identity the shimmed age-keygen -y rejects) must leave the
/// keystore untouched. The shim accepts anything, so simulate by sending an
/// empty paste three times.
#[test]
fn restore_bad_paste_leaves_keystore_clean() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey"],
        "\n\n\n",
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        !keystore.join("keys/rkey").exists(),
        "no half-created key dir after a failed paste"
    );
}

/// `keys restore --rekey DIR` re-encrypts containers the identity opens.
#[test]
fn restore_rekey_sweep_rewrites_containers() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    let before = sealed_to(&shim.se_point);
    fs::write(work.path().join(".env"), &before).unwrap();

    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey", "--rekey", "."],
        &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("re-encrypted"), "sweep reported: {stderr}");
    let after = fs::read_to_string(work.path().join(".env")).unwrap();
    assert!(after.contains("AI_ENV=1"), "still a container");
    // Shim round-trips bytes (decrypt=cat, encrypt=cat), so the PAYLOAD is
    // unchanged — but the file is rewritten as the full canonical container
    // (header comment + metadata vars).
    let payload = |t: &str| {
        t.lines().find(|l| l.starts_with("AI_ENV_DATA=")).map(str::to_owned).unwrap()
    };
    assert_eq!(payload(&after), payload(&before));
    assert!(after.contains("AI_ENV_README"), "canonical container written");
}

/// `keys add-recipient`: append, label, idempotency, and the private-identity
/// mispaste guard.
#[test]
fn keys_add_recipient_flow() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let x_rec = x25519_recipient();

    // Add with a label.
    let out = run_ai_env(
        &shim,
        &keystore,
        work.path(),
        &["keys", "add-recipient", "testkey", &x_rec, "--label", "server-devnet (SSM)"],
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let recipients = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();
    assert!(recipients.lines().any(|l| l.trim() == x_rec));
    assert!(recipients.contains("server-devnet (SSM)"), "label comment: {recipients}");

    // Idempotent: exit 0, still exactly one occurrence.
    let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", "testkey", &x_rec]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("already a recipient"));
    let recipients = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();
    assert_eq!(recipients.lines().filter(|l| l.trim() == x_rec).count(), 1);
}

#[test]
fn keys_add_recipient_rejects_private_identity_paste() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let before = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();

    let out = run_ai_env(
        &shim,
        &keystore,
        work.path(),
        &["keys", "add-recipient", "testkey", &stand_in_identity("AGE-SECRET-KEY-1")],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("PRIVATE identity"), "loud guard message: {err}");
    let after = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();
    assert_eq!(after, before, "recipients.txt must be untouched");
}

#[test]
fn keys_add_recipient_rejects_junk_and_unknown_key() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);

    let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", "testkey", &format!("{}!!", x25519_recipient())]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a valid age recipient"));

    let out = run_ai_env(
        &shim,
        &keystore,
        work.path(),
        &["keys", "add-recipient", "nosuchkey", &x25519_recipient()],
    );
    assert_eq!(out.status.code(), Some(4));
}

/// C4a: no key of this ai-env is post-quantum yet, and age seals no file to a
/// classic and a post-quantum recipient together: both hybrid kinds are
/// refused before recipients.txt is written and before age seals the probe.
#[test]
fn keys_add_recipient_refuses_post_quantum_recipients() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let path = keystore.join("keys/testkey/recipients.txt");
    let before = fs::read_to_string(&path).unwrap();

    for recipient in [tagpq_recipient(), pq_recipient()] {
        let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", "testkey", &recipient]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("that is a post-quantum recipient") && err.contains("ask for a classic recipient"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), before, "recipients.txt must be untouched");
    }
    let log = shim.argv_log();
    assert!(log.lines().all(|l| l == "age --version"), "only the version probe ran: {log}");
}

/// `keys add-recipient` with another local key's enclave recipient, also in
/// its `age1se1…` form, names that key: files sealed from then on match both.
/// Any other tagged recipient is the other party's hardware.
#[test]
fn keys_add_recipient_names_the_local_key_a_recipient_belongs_to() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let other = stand_in_point();
    let key_dir = keystore.join("keys/otherkey");
    fs::create_dir_all(&key_dir).unwrap();
    fs::write(key_dir.join("identity.txt"), format!("{}\n", stand_in_identity("AGE-PLUGIN-SE-1"))).unwrap();
    fs::write(key_dir.join("recipients.txt"), format!("{}\n{}\n", x25519_recipient(), tag_recipient(&other))).unwrap();

    let warning = "WARNING: this is key \"otherkey\"'s Secure Enclave recipient";
    let note = "does not affect this keystore's key resolution";
    for (recipient, collides) in [
        (tag_recipient(&other), true),
        (bech32("age1se", &other), true),
        (tag_recipient(&stand_in_point()), false),
        (bech32("age1se", &stand_in_point()), false),
    ] {
        let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", "testkey", &recipient]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!((said.contains(warning), said.contains(note)), (collides, !collides), "{said}");
    }
}

// ---- v5.2 audit-fix regressions ---------------------------------------------

/// F3: a self-test failure must remove the half-created key AND not leave a
/// dangling `default` pointing at it.
#[test]
fn restore_self_test_failure_cleans_up_and_leaves_no_default() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();

    let out = run_ai_env_stdin_env(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey"],
        &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
        &[("AI_ENV_SHIM_FAIL_DECRYPT", "1")],
    );
    assert_eq!(out.status.code(), Some(1), "stdout: {}", String::from_utf8_lossy(&out.stdout));
    assert!(!keystore.join("keys/rkey").exists(), "key dir removed after self-test failure");
    assert!(
        !keystore.join("default").exists(),
        "default must not dangle at a removed key"
    );
}

/// C5: an invalid (non-AGE-SECRET-KEY) paste is rejected per attempt and the
/// command aborts cleanly after three.
#[test]
fn restore_invalid_paste_retries_then_aborts() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();

    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey"],
        "not-a-key\nstill-not-a-key\nnope\n",
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.matches("not a valid AGE-SECRET-KEY line").count() >= 3,
        "each attempt gets feedback (on stderr, not stdout): {err}"
    );
    assert!(err.contains("no valid recovery identity"));
    assert!(!keystore.join("keys/rkey").exists());
}

/// F2/C4: uppercase input is normalized to lowercase before validate, dedupe,
/// and append — age only accepts lowercase in -R files.
#[test]
fn add_recipient_normalizes_uppercase() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let x_rec = x25519_recipient();
    let upper = x_rec.to_ascii_uppercase();

    let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", "testkey", &upper]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let recipients = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();
    assert!(recipients.lines().any(|l| l.trim() == x_rec), "stored lowercase: {recipients}");
    assert!(!recipients.contains(&upper), "no uppercase line: {recipients}");

    // The lowercase twin is a duplicate of what was just added.
    let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", "testkey", &x_rec]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("already a recipient"));
    let recipients = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();
    assert_eq!(recipients.lines().filter(|l| l.trim() == x_rec).count(), 1);
}

/// F4: a label with an embedded newline would inject live recipient lines.
#[test]
fn add_recipient_rejects_multiline_label() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let before = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();

    let out = run_ai_env(
        &shim,
        &keystore,
        work.path(),
        &[
            "keys",
            "add-recipient",
            "testkey",
            &x25519_recipient(),
            "--label",
            &format!("ok\n{}", x25519_recipient()),
        ],
    );
    assert_eq!(out.status.code(), Some(2), "usage error");
    let after = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();
    assert_eq!(after, before, "recipients.txt untouched");
}

/// F4 (restore half): --strongbox-entry is interpolated into a recipients.txt
/// comment and must be a single line.
#[test]
fn keygen_rejects_multiline_strongbox_entry() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    let out = run_ai_env(
        &shim,
        &keystore,
        work.path(),
        &["keygen", "k1", "--strongbox-entry", &format!("vault\n{}", x25519_recipient())],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(!keystore.join("keys/k1").exists());
}

/// What every C1 refusal of a new key says: why (age-keygen's post-quantum
/// identities), and that nothing was created.
fn assert_pq_keygen_refusal(out: &std::process::Output, what: &str) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{what}: {err}");
    assert!(err.contains("post-quantum identities (AGE-SECRET-KEY-PQ-1"), "{what}: {err}");
    assert!(err.contains("with or without a recovery identity"), "{what}: {err}");
    assert!(err.contains("nothing was created"), "{what}: {err}");
}

/// `keys restore --new-recovery`'s own C1 refusal: no fresh recovery identity
/// until this ai-env supports post-quantum keys, and what restoring with the
/// suspect identity instead costs. Never keygen's pointer to restoring with
/// an existing identity, and no stopgap.
fn assert_pq_new_recovery_refusal(out: &std::process::Output, what: &str) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{what}: {err}");
    assert!(err.contains("post-quantum identities (AGE-SECRET-KEY-PQ-1…): `--new-recovery` cannot make a fresh recovery identity until this ai-env supports post-quantum keys — nothing was created."), "{what}: {err}");
    assert!(err.contains("Restoring instead with an identity you suspect seals every file to it again, so whoever holds it can keep reading them until it is replaced."), "{what}: {err}");
    assert!(!err.contains("with an existing recovery identity") && !err.contains("-pq=false"), "{what}: {err}");
}

/// One of the C1 refusal checks above, for a test that runs both commands.
type RefusalCheck = fn(&std::process::Output, &str);

/// C1: from age 1.4.0 on, age-keygen makes post-quantum identities, which
/// this ai-env cannot use as recovery identities yet, and it makes no new key
/// until it has post-quantum ones. `keygen` refuses before anything exists:
/// no keystore directory, no enclave key (the plugin's keygen never runs),
/// with `--no-recovery` too. On the version alone age-keygen does not run
/// either; an age-keygen that prints a post-quantum identity beside an age
/// that reports an older version is refused by that output (the backstop).
#[test]
fn keygen_refuses_a_post_quantum_age_keygen_before_anything_exists() {
    let v14 = &[("AI_ENV_SHIM_AGE_VERSION", "v1.4.0")][..];
    for (args, envs, keygen_ran) in [
        (&["keygen", "k1"][..], v14, false),
        (&["keygen", "k1", "--no-recovery"][..], v14, false),
        (&["keygen", "k1"][..], &[("AI_ENV_SHIM_KEYGEN_PQ", "1")][..], true),
    ] {
        let what = format!("{args:?} {envs:?}");
        let shim = Shim::new();
        let work = tempfile::tempdir().unwrap();
        let keystore = work.path().join("ks");
        let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), args, "", envs);
        assert_pq_keygen_refusal(&out, &what);
        assert!(!keystore.exists(), "{what}: nothing created, not even the keystore");
        let log = shim.argv_log();
        assert!(!log.contains("age-plugin-se keygen"), "{what}: no enclave key: {log}");
        assert_eq!(log.lines().any(|l| l.trim_end() == "age-keygen"), keygen_ran, "{what}: {log}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("AGE-SECRET-KEY") && !stdout.contains("NO recovery identity"), "{what}: nothing shown: {stdout}");
    }
}

/// C1: `keys restore --new-recovery` makes a recovery identity too, so it is
/// refused, with its own message, before the old identity is asked for and
/// before anything is created, not even the keystore: on the version alone,
/// or (the backstop) on an age-keygen that prints a post-quantum identity
/// beside an age that reports an older version. A plain `keys restore` still
/// takes an existing (classic) recovery identity with age 1.4.0, but refuses
/// a pasted post-quantum one before any enclave key exists (it could share no
/// file with one).
#[test]
fn restore_new_recovery_is_refused_and_classic_restore_still_works_with_age_1_4() {
    let v14 = [("AI_ENV_SHIM_AGE_VERSION", "v1.4.0")];
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let container = sealed_to(&stand_in_point());
    fs::write(work.path().join(".env"), &container).unwrap();
    for (envs, keygen_ran) in [(&v14[..], false), (&[("AI_ENV_SHIM_KEYGEN_PQ", "1")][..], true)] {
        let what = format!("restore --new-recovery {envs:?}");
        let shim = Shim::new();
        let out = run_ai_env_stdin_env(
            &shim,
            &keystore,
            work.path(),
            &["keys", "restore", "rkey", "--new-recovery", "--rekey", "."],
            &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
            envs,
        );
        assert_pq_new_recovery_refusal(&out, &what);
        assert!(!String::from_utf8_lossy(&out.stderr).contains("Paste the"), "{what}: no identity asked for");
        assert!(!keystore.exists(), "{what}: nothing created, not even the keystore");
        let log = shim.argv_log();
        assert!(!log.contains("age-plugin-se keygen") && !log.contains("age-keygen -y"), "{what}: nothing asked, nothing created: {log}");
        assert_eq!(log.lines().any(|l| l.trim_end() == "age-keygen"), keygen_ran, "{what}: {log}");
        assert_eq!(fs::read_to_string(work.path().join(".env")).unwrap(), container, "{what}: no file touched");
    }

    let shim = Shim::new();
    let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), &["keys", "restore", "rkey"], &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")), &v14);
    assert!(out.status.success(), "plain restore: {}", String::from_utf8_lossy(&out.stderr));
    let recipients = fs::read_to_string(keystore.join("keys/rkey/recipients.txt")).unwrap();
    assert!(recipients.contains(&shim.x_rec), "the pasted identity's recipient: {recipients}");

    // A pasted post-quantum identity, which age-keygen 1.4.0 turns into an
    // `age1pq1…` recipient: refused after `-y`, before the plugin's keygen.
    let pq_shim = Shim::new();
    let pq = [("AI_ENV_SHIM_AGE_VERSION", "v1.4.0"), ("AI_ENV_SHIM_KEYGEN_PQ", "1")];
    let out = run_ai_env_stdin_env(&pq_shim, &keystore, work.path(), &["keys", "restore", "pqkey"], &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-PQ-1")), &pq);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "post-quantum paste: {err}");
    assert!(err.contains("not a classic X25519 one") && err.contains("nothing was created"), "{err}");
    assert!(!keystore.join("keys/pqkey").exists());
    let log = pq_shim.argv_log();
    assert!(log.contains("age-keygen -y") && !log.contains("age-plugin-se keygen"), "derived, then nothing created: {log}");
}

/// C1: with age 1.4.0 or later, `keygen` and `keys restore --new-recovery`
/// refuse right after checking their arguments: before the existing-name
/// check, whose `keys forget` advice cannot lead to a new key (and a forget
/// cannot be undone), and before the plugin check (exit 5). Only the probe
/// runs. The plugin rows drop the shim's plugin: where no other
/// age-plugin-se is installed they show the refusal comes first; Homebrew's
/// bin is always searched, so on a Mac that has one they find it, and it
/// never runs.
#[test]
fn a_post_quantum_age_keygen_is_refused_before_the_name_and_plugin_checks() {
    let v14 = [("AI_ENV_SHIM_AGE_VERSION", "v1.4.0")];
    let commands: [(&[&str], RefusalCheck); 2] = [
        (&["keygen"], assert_pq_keygen_refusal),
        (&["keys", "restore", "--new-recovery"], assert_pq_new_recovery_refusal),
    ];
    for (command, assert_refusal) in commands {
        let shim = Shim::new();
        let work = tempfile::tempdir().unwrap();
        let keystore = work.path().join("ks");
        fake_keystore(&keystore);
        let identity = fs::read_to_string(keystore.join("keys/testkey/identity.txt")).unwrap();
        let args = [command, &["testkey"]].concat();
        let what = format!("{args:?}, an existing key");
        let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), &args, "", &v14);
        assert_refusal(&out, &what);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("already exists") && !err.contains("keys forget"), "{what}: {err}");
        assert_eq!(fs::read_to_string(keystore.join("keys/testkey/identity.txt")).unwrap(), identity, "{what}: the key as it was");
        assert!(shim.argv_log().lines().all(|l| l == "age --version"), "{what}: only the probe: {}", shim.argv_log());

        let shim = Shim::new();
        fs::remove_file(shim.dir.path().join("age-plugin-se")).unwrap();
        let work = tempfile::tempdir().unwrap();
        let keystore = work.path().join("ks");
        let args = [command, &["k1"]].concat();
        let what = format!("{args:?}, no plugin in the shim");
        let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), &args, "", &v14);
        assert_refusal(&out, &what);
        assert!(!String::from_utf8_lossy(&out.stderr).contains("brew install age-plugin-se"), "{what}");
        assert!(!keystore.exists(), "{what}: nothing created");
        assert!(shim.argv_log().lines().all(|l| l == "age --version"), "{what}: only the probe: {}", shim.argv_log());
    }
}

/// F2 belt-and-braces: if age rejects the updated recipients file, the append
/// is rolled back — recipients.txt can never be left in a broken state.
#[test]
fn add_recipient_probe_failure_rolls_back() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let before = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();

    let out = run_ai_env_env(
        &shim,
        &keystore,
        work.path(),
        &[
            "keys",
            "add-recipient",
            "testkey",
            &x25519_recipient(),
        ],
        &[("AI_ENV_SHIM_FAIL_ENCRYPT", "1")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("rolled back"));
    let after = fs::read_to_string(keystore.join("keys/testkey/recipients.txt")).unwrap();
    assert_eq!(after, before, "append rolled back");
}

/// F7 + F16: with --rekey, the >10 gate counts only the key's own files, and
/// the "already a recipient" path still runs the sweep.
#[test]
fn add_recipient_rekey_gate_ignores_foreign_files_and_reruns_sweep() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mine = fake_keystore(&keystore);
    let x_rec = x25519_recipient();

    // 12 foreign containers (would trip the >10 gate if counted) + 2 ours.
    let foreign = sealed_to(&stand_in_point());
    for i in 0..12 {
        fs::write(work.path().join(format!("foreign{i}.env")), &foreign).unwrap();
    }
    fs::write(work.path().join("mine1.env"), sealed_to(&mine)).unwrap();
    fs::write(work.path().join("mine2.env"), sealed_to(&mine)).unwrap();

    // No --yes: succeeds because only the 2 matching files count.
    let out = run_ai_env(
        &shim,
        &keystore,
        work.path(),
        &["keys", "add-recipient", "testkey", &x_rec, "--rekey", "."],
    );
    assert!(
        out.status.success(),
        "gate must count filtered files only\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(err.matches("re-encrypted").count(), 2, "both owned files swept: {err}");
    assert_eq!(err.matches("skipping ").count(), 12, "foreign files skipped: {err}");

    // Re-run: idempotent on the recipient, but the sweep must still happen.
    let out = run_ai_env(
        &shim,
        &keystore,
        work.path(),
        &["keys", "add-recipient", "testkey", &x_rec, "--rekey", "."],
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("already a recipient"));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).matches("re-encrypted").count(),
        2,
        "sweep runs even when the recipient was already present"
    );
}

/// F5: `keys restore NAME --rekey .` on an EXISTING key runs sweep-only mode —
/// the paste is verified against the stored recovery recipient, no new key.
#[test]
fn restore_sweep_only_on_existing_key() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mine = fake_keystore(&keystore);
    fs::write(
        keystore.join("keys/testkey/meta.toml"),
        format!(
            "created = \"2026-08-30\"\naccess_control = \"none\"\n\
             recovery_recipient = \"{}\"\n",
            shim.x_rec
        ),
    )
    .unwrap();
    let identity_before = fs::read_to_string(keystore.join("keys/testkey/identity.txt")).unwrap();
    fs::write(work.path().join(".env"), sealed_to(&mine)).unwrap();

    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "testkey", "--rekey", "."],
        &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
    );
    assert!(
        out.status.success(),
        "stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("sweep-only"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("re-encrypted"));
    // No new key was created: identity untouched, plugin keygen never ran.
    assert_eq!(
        fs::read_to_string(keystore.join("keys/testkey/identity.txt")).unwrap(),
        identity_before
    );
    assert!(!shim.argv_log().contains("age-plugin-se keygen"));
    // Possession + match counts as the quarterly drill.
    let meta = fs::read_to_string(keystore.join("keys/testkey/meta.toml")).unwrap();
    assert!(meta.contains("recovery_verified"), "{meta}");
}

/// F5 guard: in sweep-only mode a valid identity for the WRONG key bails
/// without touching anything.
#[test]
fn restore_sweep_only_wrong_identity_bails() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mine = fake_keystore(&keystore);
    // Expect a recipient the shim's age-keygen -y will NOT derive.
    fs::write(
        keystore.join("keys/testkey/meta.toml"),
        format!(
            "created = \"2026-08-30\"\naccess_control = \"none\"\n\
             recovery_recipient = \"{}\"\n",
            x25519_recipient()
        ),
    )
    .unwrap();
    let container = sealed_to(&mine);
    fs::write(work.path().join(".env"), &container).unwrap();

    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "testkey", "--rekey", "."],
        &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("WRONG RECOVERY KEY"));
    assert_eq!(fs::read_to_string(work.path().join(".env")).unwrap(), container);
}

/// F6: `--new-recovery --rekey` pastes the OLD identity for the sweep and
/// still runs the full fresh ceremony for the new one.
#[test]
fn restore_new_recovery_with_rekey_sweeps() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    fs::write(work.path().join(".env"), sealed_to(&shim.se_point)).unwrap();

    // Line 1: the OLD identity (sweep). Line 2: the ceremony paste-back of
    // the NEW identity the shim's age-keygen "generated".
    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey", "--new-recovery", "--rekey", "."],
        &format!("{}\n{}\n", stand_in_identity("AGE-SECRET-KEY-1"), shim.x_identity),
    );
    assert!(
        out.status.success(),
        "stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let recipients = fs::read_to_string(keystore.join("keys/rkey/recipients.txt")).unwrap();
    assert!(recipients.contains(&shim.x_rec), "fresh recovery recipient: {recipients}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("re-encrypted"),
        "the OLD identity drove the sweep"
    );
    assert!(!shim.argv_log().contains("AGE-SECRET-KEY"), "no secrets in argv");
}

/// F9/C2: a wrong-but-valid identity that opens nothing is called out loudly,
/// and a bogus --rekey directory is refused before the paste.
#[test]
fn restore_rekey_warns_when_identity_opens_nothing() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    // A container the "identity" cannot open: the shim age -d fails on the
    // AI_ENV_SHIM_FAIL marker riding after a valid age header (the payload
    // must still satisfy container::detect's is_age check).
    let mut ct = age_file(&[p256tag_stanza(&shim.se_point)]);
    ct.extend_from_slice(b"AI_ENV_SHIM_FAIL");
    fs::write(work.path().join(".env"), container(&ct)).unwrap();

    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey", "--rekey", "."],
        &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("WARNING"), "loud when nothing was re-encrypted: {stdout}");
    assert!(stdout.contains("re-encrypted 0 file(s)"), "{stdout}");

    // Typo'd directory: refused up front, before any paste or key creation.
    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "other", "--rekey", "./no-such-dir"],
        &format!("{}\n", stand_in_identity("AGE-SECRET-KEY-1")),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a readable directory"));
    assert!(!keystore.join("keys/other").exists());
}

/// `doctor --json` against the classic rows only: stdout is one JSON document
/// of the documented shape and the process exit mirrors its `exit` field.
/// The GUI row depends on the host (launchctl managername), so the test pins
/// the invariants, not a fixed exit. Excluded from `bridge` builds: those rows
/// probe the machine (rustup, aws credentials, the Cursor bundle).
#[cfg(not(feature = "bridge"))]
#[test]
fn doctor_json_shape_matches_process_exit() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mine = fake_keystore(&keystore);
    fs::write(work.path().join(".env"), sealed_to(&mine)).unwrap();

    let out = run_ai_env(&shim, &keystore, work.path(), &["doctor", "--json"]);
    let code = out.status.code().expect("exit code");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.trim().lines().count(), 1, "exactly one JSON document, no text rows: {stdout}");
    let v: serde_json::Value =
        serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {stdout}"));

    let top = v.as_object().expect("top-level object");
    for key in ["ok", "exit", "rows"] {
        assert!(top.contains_key(key), "missing {key}: {stdout}");
    }
    let exit = v["exit"].as_i64().expect("exit is an integer");
    assert_eq!(i64::from(code), exit, "process exit must equal the exit field: {stdout}");
    assert_eq!(v["ok"].as_bool(), Some(exit == 0), "{stdout}");
    assert!(exit == 0 || exit == 1, "classic rows can only yield 0 or 1: {stdout}");

    let rows = v["rows"].as_array().expect("rows is an array");
    assert!(!rows.is_empty(), "{stdout}");
    for row in rows {
        let obj = row.as_object().expect("row is an object");
        assert_eq!(obj.len(), 2, "rows carry exactly tag and text: {row}");
        assert!(matches!(row["tag"].as_str(), Some("ok" | "no" | "skip" | "warn" | "info")), "{row}");
        assert!(row["text"].is_string(), "{row}");
    }
    // The exit field follows the rows: 1 iff some row is tagged "no".
    let any_no = rows.iter().any(|r| r["tag"] == "no");
    assert_eq!(exit == 1, any_no, "{stdout}");

    // The classic rows the fixture guarantees: the shimmed age, the keystore
    // info line, the fixture key and the encrypted .env in the work dir.
    let texts: Vec<&str> = rows.iter().filter_map(|r| r["text"].as_str()).collect();
    assert!(texts.iter().any(|t| t.starts_with("age v1.3.2")), "{texts:?}");
    assert!(texts.iter().any(|t| t.starts_with("keystore: ")), "{texts:?}");
    assert!(texts.iter().any(|t| t.starts_with("key testkey")), "{texts:?}");
    assert!(texts.contains(&".env is encrypted"), "{texts:?}");
    assert!(!shim.argv_log().contains("-d "), "doctor must never decrypt: {}", shim.argv_log());
}

/// C1: `doctor --json` carries the stanza-types row: ok with the shim's age
/// v1.3.2, a warning naming `-k NAME` with a newer age (v1.5.0), never a
/// failure (the exit is the same both times, and follows the exit field).
/// The shim's plugin is no Homebrew keg, so its version is not compared.
/// Excluded from `bridge` builds, as the test above.
#[cfg(not(feature = "bridge"))]
#[test]
fn doctor_stanza_types_row_warns_for_a_newer_age_and_never_fails() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let checked = "stanza types checked against age 1.4.0 and age-plugin-se 0.3.0 \
                   (installed age-plugin-se: version unknown, not compared)";
    let mut exits = Vec::new();
    for (version, row) in [
        ("v1.3.2", serde_json::json!({"tag": "ok", "text": checked})),
        (
            "v1.5.0",
            serde_json::json!({"tag": "warn", "text": format!("{checked}; installed age 1.5.0 is newer  <- if ai-env finds no key for a file, pass -k NAME")}),
        ),
    ] {
        let out = run_ai_env_env(&shim, &keystore, work.path(), &["doctor", "--json"], &[("AI_ENV_SHIM_AGE_VERSION", version)]);
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{version}: not JSON ({e})"));
        let rows: Vec<&serde_json::Value> = v["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .filter(|r| r["text"].as_str().is_some_and(|t| t.starts_with("stanza types")))
            .collect();
        assert_eq!(rows, [&row], "{version}: {v}");
        let code = out.status.code().expect("exit code");
        assert_eq!(Some(i64::from(code)), v["exit"].as_i64(), "{version}: {v}");
        exits.push(code);
    }
    assert_eq!(exits[0], exits[1], "the warning changes no exit");
}

/// The `doctor --json` rows whose text starts with `prefix`.
#[cfg(not(feature = "bridge"))]
fn doctor_rows(out: &std::process::Output, prefix: &str) -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("not JSON ({e})"));
    let rows = v["rows"].as_array().expect("rows");
    rows.iter().filter(|r| r["text"].as_str().is_some_and(|t| t.starts_with(prefix))).cloned().collect()
}

/// C1: the doctor reads age-plugin-se's version from its Homebrew keg,
/// through the link in Homebrew's bin (`bin/age-plugin-se` to
/// `Cellar/age-plugin-se/VERSION/bin/age-plugin-se`), and never starts it. A
/// keg of the checked release is ok, with a `_N` revision suffix too; a newer
/// one warns; a plugin outside an age-plugin-se keg (another formula's keg,
/// or the shim's own file) is "version unknown". Excluded from `bridge`
/// builds, as the tests above.
#[cfg(not(feature = "bridge"))]
#[test]
fn doctor_reads_the_plugin_version_from_its_homebrew_keg() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let checked = "stanza types checked against age 1.4.0 and age-plugin-se 0.3.0";
    let unknown = format!("{checked} (installed age-plugin-se: version unknown, not compared)");
    let newer = format!("{checked}; installed age-plugin-se 0.4.0 is newer  <- if ai-env finds no key for a file, pass -k NAME");
    for (keg, tag, text) in [
        (Some("age-plugin-se/0.3.0"), "ok", checked),
        (Some("age-plugin-se/0.3.0_1"), "ok", checked),
        (Some("age-plugin-se/0.4.0"), "warn", newer.as_str()),
        (Some("age/1.4.0"), "ok", unknown.as_str()),
        (None, "ok", unknown.as_str()),
    ] {
        // TMP/Cellar/KEG/bin/age-plugin-se (the shim's plugin), and
        // TMP/bin/age-plugin-se linking to it, first on PATH.
        let brew = tempfile::tempdir().unwrap();
        let mut path = shim.path_env();
        if let Some(keg) = keg {
            let keg_bin = brew.path().join("Cellar").join(keg).join("bin");
            fs::create_dir_all(&keg_bin).unwrap();
            fs::copy(shim.dir.path().join("age-plugin-se"), keg_bin.join("age-plugin-se")).unwrap();
            fs::create_dir(brew.path().join("bin")).unwrap();
            let link = Path::new("../Cellar").join(keg).join("bin/age-plugin-se");
            std::os::unix::fs::symlink(link, brew.path().join("bin/age-plugin-se")).unwrap();
            path = format!("{}:{path}", brew.path().join("bin").display());
        }
        let out = run_ai_env_env(&shim, &keystore, work.path(), &["doctor", "--json"], &[("PATH", &path)]);
        assert_eq!(doctor_rows(&out, "stanza types"), [serde_json::json!({"tag": tag, "text": text})], "{keg:?}");
    }
    assert!(!shim.argv_log().lines().any(|l| l.starts_with("age-plugin-se")), "never started: {}", shim.argv_log());
}

/// C1: with no key, the doctor's fix for age 1.4.0 or later is not `ai-env
/// keygen NAME`, which it refuses: keygen waits for post-quantum keys, and
/// what still works. An older age keeps the keygen hint. Excluded from
/// `bridge` builds, as the tests above.
#[cfg(not(feature = "bridge"))]
#[test]
fn doctor_without_keys_says_keygen_waits_with_age_1_4() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    for (version, text) in [
        ("v1.3.2", "no keys — run: ai-env keygen NAME"),
        (
            "v1.4.0",
            "no keys — ai-env keygen waits for post-quantum keys with age 1.4.0 or newer; an existing key or ai-env keys restore NAME still works",
        ),
    ] {
        let out = run_ai_env_env(&shim, &keystore, work.path(), &["doctor", "--json"], &[("AI_ENV_SHIM_AGE_VERSION", version)]);
        assert_eq!(doctor_rows(&out, "no keys"), [serde_json::json!({"tag": "no", "text": text})], "{version}");
    }
}

/// No credential in ai-env's environment reaches `age`, `age-keygen` or
/// `age-plugin-se` as the keygen ceremony starts them: `keys restore
/// --new-recovery --rekey` starts all three (age-keygen -y on the old
/// identity's paste, the plugin's keygen, age-keygen for the new recovery
/// identity and -y on its paste-back, age for the self-test and the sweep).
/// A wrapper in front of each fake logs which of `CHILD_ENV_REMOVED`'s names
/// it was given, never a value: ai-env had all of them, with stand-in
/// values, and no tool got one (the plugin's keygen got them all before it
/// was started as every age-family tool is, `age_cmd::tool_cmd`).
#[test]
fn ceremony_tools_never_inherit_a_credential() {
    use std::os::unix::fs::PermissionsExt as _;
    let names = ai_env_cli::age_cmd::CHILD_ENV_REMOVED;
    let shim = Shim::new();
    let seen = shim.dir.path().join("env.log");
    let fields: String = names.iter().map(|n| format!(" {n}=${{{n}+set}}")).collect();
    for name in ["age", "age-keygen", "age-plugin-se"] {
        let real = shim.dir.path().join(format!("real-{name}"));
        fs::rename(shim.dir.path().join(name), &real).unwrap();
        let wrapper = format!("#!/bin/sh\necho \"{name}{fields}\" >> '{}'\nexec /bin/sh '{}' \"$@\"\n", seen.display(), real.display());
        fs::write(shim.dir.path().join(name), wrapper).unwrap();
        fs::set_permissions(shim.dir.path().join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    fs::write(work.path().join(".env"), sealed_to(&shim.se_point)).unwrap();
    // Stand-ins, no credential's shape: only whether each name is set is read.
    let values: Vec<String> = names.iter().map(|n| format!("{}-ceremony-stand-in", n.to_ascii_lowercase())).collect();
    let envs: Vec<(&str, &str)> = names.iter().zip(&values).map(|(n, v)| (*n, v.as_str())).collect();
    let out = run_ai_env_stdin_env(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey", "--new-recovery", "--rekey", "."],
        &format!("{}\n{}\n", stand_in_identity("AGE-SECRET-KEY-1"), shim.x_identity),
        &envs,
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = fs::read_to_string(&seen).unwrap();
    for tool in ["age ", "age-keygen ", "age-plugin-se "] {
        assert!(log.lines().any(|l| l.starts_with(tool)), "{tool}was started: {log}");
    }
    let given: Vec<&str> = log.lines().filter(|l| l.contains("=set")).collect();
    assert!(given.is_empty(), "a tool was given a credential's name: {given:?}");
}
