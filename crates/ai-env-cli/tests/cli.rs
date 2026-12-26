//! Integration tests against the real `ai-env` binary with a FAKE `age` on
//! PATH that records its argv. These enforce the security invariants:
//!  * EXACTLY ONE `-i` per decrypt invocation (age tries native identities
//!    first — two identities could silently bypass Touch ID)
//!  * no secret material in argv
//!  * exit 4 / exit 6 are decided WITHOUT spawning age
//!
//! What only the real age can show (that a post-quantum key's files open, that
//! a classic line seals nothing) runs with the installed one, `Shim::real`.
//!
//! Every recipient, identity and age file they use is made when they run
//! (tests/common/age_material.rs): none is committed.
#[path = "common/age_material.rs"]
mod age_material;
#[path = "common/pty.rs"]
mod pty;

use age_material::{
    age_file, bech32, hybrid_identity, hybrid_key, hybrid_recipient, keystore_meta, mlkem768p256tagv2_stanza,
    mlkem768x25519_stanza, p256tag_stanza, p256tagv2_stanza, pq_recipient, random_bytes, stand_in_hybrid,
    stand_in_identity, stand_in_point, tag_recipient, tagpq_recipient, x25519_recipient,
};
use pty::Pty;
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
    /// shim): its point, its `age1tag1…` recipient and, for a key made with
    /// `--pq`, its `age1tagpq1…` one.
    se_point: [u8; 33],
    se_rec: String,
    se_pq_rec: String,
    /// The recovery identity `age-keygen -pq` makes (a stand-in, per shim),
    /// what a ceremony's paste-back must be, and its `age1pq1…` recipient.
    pq_identity: String,
    pq_rec: String,
    /// A classic identity, and the `age1…` recipient `age-keygen -y` derives:
    /// from any classic one, as far as the fake goes.
    x_identity: String,
    x_rec: String,
}

/// The fake `age` ([`Shim::new`]); `@…@` is filled in per shim.
const FAKE_AGE: &str = r#"#!/bin/sh
echo "age $*" >> '@LOG@'
case "$1" in --version) echo "${AI_ENV_SHIM_AGE_VERSION:-v1.4.0}"; exit 0;; esac
quantum='age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning'
mode=e; recipients=; prev=
for a in "$@"; do
  [ "$a" = -d ] && mode=d
  [ "$prev" = -R ] && recipients=$a
  prev=$a
done
if [ "$mode" = d ]; then
  if [ "$AI_ENV_SHIM_FAIL_DECRYPT" = 1 ]; then
    cat > /dev/null; echo 'age: error: shim decrypt failure' >&2; exit 1
  fi
  t=$(mktemp); cat > "$t"
  if grep -aq AI_ENV_SHIM_FAIL "$t"; then
    rm -f "$t"; echo 'age: error: no identity matched any of the recipients' >&2; exit 1
  fi
  cat "${AI_ENV_SHIM_OPENS:-$t}"; rm -f "$t"
  exit 0
fi
if [ "$AI_ENV_SHIM_FAIL_ENCRYPT" = 1 ] || { [ "$AI_ENV_SHIM_FAIL_ENCRYPT" = pair ] && grep -q '^age1tag' "$recipients"; }; then
  cat > /dev/null; echo 'age: error: shim encrypt failure' >&2; exit 1
fi
hybrid=$(grep -v '^#' "$recipients" | grep -Ec '^age1(tag)?pq1')
classic=$(grep -v '^#' "$recipients" | grep -Evc '^age1(tag)?pq1|^ *$')
if [ "$classic" -gt 0 ] && [ "$AGE_PQC_REQUIRED" = ALLOW_ONLY_DECRYPT ]; then
  cat > /dev/null; echo 'age: error: refusing to encrypt to recipients that are not post-quantum' >&2; exit 1
fi
if [ "$classic" -gt 0 ] && [ "$hybrid" -gt 0 ]; then
  cat > /dev/null; echo "age: error: incompatible recipients: can't mix post-quantum and classic recipients" >&2; exit 1
fi
[ "$classic" -gt 0 ] && echo "$quantum" >&2
cat
"#;

/// The fake `age-keygen`.
const FAKE_AGE_KEYGEN: &str = r#"#!/bin/sh
echo "age-keygen $*" >> '@LOG@'
case "$1" in
  --version) echo "${AI_ENV_SHIM_AGE_VERSION:-v1.4.0}"; exit 0;;
  -y)
    read -r line
    case "$line" in
      @PQ_IDENTITY@) echo @PQ_REC@; exit 0;;
      AGE-SECRET-KEY-1*) echo @X_REC@; exit 0;;
    esac
    echo 'age-keygen: error: malformed secret key' >&2; exit 1;;
  -pq)
    if [ "$AI_ENV_SHIM_KEYGEN" = classic ]; then
      printf '# created: shim\n# public key: %s\n%s\n' @X_REC@ @X_IDENTITY@
    else
      printf '# created: shim\n# public key: %s\n%s\n' @PQ_REC@ @PQ_IDENTITY@
    fi
    exit 0;;
esac
echo 'age-keygen: error: shim: ai-env asks for the kind it wants by name' >&2; exit 1
"#;

/// The fake `age-plugin-se`: like 0.3.0, it prints its errors on stdout.
const FAKE_AGE_PLUGIN_SE: &str = r##"#!/bin/sh
echo "age-plugin-se $*" >> '@LOG@'
case "$*" in
  --version) echo "${AI_ENV_SHIM_PLUGIN_VERSION-v0.3.0}"; exit 0;;
  'keygen --help')
    echo '  --recipient-type=TYPE'
    [ "$AI_ENV_SHIM_PLUGIN" = no-pq ] || echo '  --pq  Generate a post-quantum key'
    exit 0;;
  'keygen '*) ;;
  *) echo 'age-plugin-se: error: shim: only keygen'; exit 255;;
esac
out=; pq=; prev=
for a in "$@"; do
  [ "$prev" = -o ] && out=$a
  [ "$a" = --pq ] && pq=1
  prev=$a
done
classic=@SE_REC@; hybrid=@SE_PQ_REC@
[ "$AI_ENV_SHIM_PLUGIN" = fails ] && { echo 'age-plugin-se: error: shim keygen failure'; exit 255; }
[ "$AI_ENV_SHIM_PLUGIN" = other-point ] && classic=@OTHER_REC@
if [ "$AI_ENV_SHIM_PLUGIN" != writes-nothing ]; then
  {
    echo "# public key: $classic"
    [ -n "$pq" ] && [ "$AI_ENV_SHIM_PLUGIN" != no-pq-line ] && echo "# public key (post-quantum): $hybrid"
    [ "$AI_ENV_SHIM_PLUGIN" = two-pq-lines ] && echo "# public key (post-quantum): $hybrid"
    echo @SE_IDENTITY@
  } > "$out"
fi
printed=$classic; [ -n "$pq" ] && printed=$hybrid
[ "$AI_ENV_SHIM_PLUGIN" = other-printed ] && printed=@OTHER_PQ_REC@
echo "Public key: $printed"
"##;

/// Run in front of a real tool, so that its argv is logged too.
const LOGGED: &str = "#!/bin/sh\necho \"@NAME@ $*\" >> '@LOG@'\nexec '@REAL@' \"$@\"\n";

impl Shim {
    /// A fake `age`/`age-keygen`/`age-plugin-se` that records argv and emits
    /// canned but structurally-correct output:
    /// * `age --version` -> v1.4.0; otherwise echoes stdin (so an encrypt or
    ///   decrypt round-trips bytes unchanged). An encrypt treats a classic
    ///   recipient as age 1.4.0 does: a warning on stderr, a refusal beside a
    ///   post-quantum one or with AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT.
    ///   Failure switches: AI_ENV_SHIM_FAIL_DECRYPT=1 /
    ///   AI_ENV_SHIM_FAIL_ENCRYPT=1 fail that mode outright (=pair: only to
    ///   recipients with an enclave key among them), and a decrypt whose stdin
    ///   contains AI_ENV_SHIM_FAIL fails per-file (encrypt=cat, so a
    ///   container's "ciphertext" IS its plaintext and can carry the marker).
    ///   AI_ENV_SHIM_OPENS names a file a decrypt prints instead;
    /// * `age-keygen -pq` -> an identity file (`pq_identity`; with
    ///   AI_ENV_SHIM_KEYGEN=classic a classic one). Without -pq it fails.
    ///   `age-keygen -y` derives `pq_rec` from that whole identity alone and
    ///   `x_rec` from a classic one, REJECTING anything else;
    /// * `age-plugin-se keygen ... -o PATH` -> writes the identity file of
    ///   `se_point`, with the post-quantum public key line for `--pq`.
    ///   AI_ENV_SHIM_PLUGIN names what it gets wrong (the ceremony tests).
    ///
    /// AI_ENV_SHIM_AGE_VERSION and AI_ENV_SHIM_PLUGIN_VERSION replace what
    /// `--version` prints. A fake `sw_vers` says macOS 26.1, or
    /// AI_ENV_SHIM_MACOS: no test asks this machine's.
    ///
    /// Its keys are stand-ins made per shim (tests/common/age_material.rs).
    fn new() -> Self {
        let pq = (stand_in_identity("AGE-SECRET-KEY-PQ-1"), pq_recipient());
        let x = (stand_in_identity("AGE-SECRET-KEY-1"), x25519_recipient());
        Self::make(stand_in_hybrid(), pq, x, |name| match name {
            "age" => FAKE_AGE.to_string(),
            _ => FAKE_AGE_KEYGEN.to_string(),
        })
    }

    /// The installed age and age-keygen behind the shim's log, with the fake
    /// plugin and `sw_vers`: every key here is one age takes, made now. `None`,
    /// after a line on stderr, without an age 1.4.0 or newer, which
    /// AI_ENV_AGE_REQUIRED=1 makes a failure (as `make test` does where it is
    /// expected).
    fn real(test: &str) -> Option<Self> {
        use ai_env_cli::age_cmd::{effective_path, find_in_path, AgeTool};
        use std::io::Write as _;
        if let Err(why) = AgeTool::probe() {
            assert_ne!(std::env::var("AI_ENV_AGE_REQUIRED").as_deref(), Ok("1"), "{test} needs a real age: {why}");
            // Past libtest's capture, so that every log shows the skip.
            let _ = writeln!(std::io::stderr(), "{test}: skipped, no real age: {why}");
            return None;
        }
        let tool = |name: &str| find_in_path(name, &effective_path()).expect("found by the probe");
        let keygen = |kind: &str| {
            let out = Command::new(tool("age-keygen")).arg(kind).output().unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            let identity = text.lines().find(|l| l.starts_with("AGE-SECRET-KEY-")).expect("an identity");
            let recipient = text.lines().find_map(|l| l.strip_prefix("# public key: ")).expect("its recipient");
            (identity.to_string(), recipient.to_string())
        };
        // The enclave's halves: an ML-KEM-768 key of age-keygen's, and openssl's P-256 point (the end of its DER).
        let Ok(ai_env_age::Recipient::Pq(ml_kem)) = ai_env_age::decode_recipient(&keygen("-pq").1) else {
            panic!("age-keygen -pq makes an age1pq1… recipient");
        };
        let ec = "openssl ecparam -name prime256v1 -genkey -noout | openssl ec -pubout -outform DER 2>/dev/null";
        let der = Command::new("/bin/sh").args(["-c", ec]).output().unwrap().stdout;
        assert_eq!(der.len(), 91, "openssl's P-256 public key");
        let enclave = hybrid_key(&ml_kem[..1184], &der[der.len() - 65..]);
        Some(Self::make(enclave, keygen("-pq"), keygen("-pq=false"), |name| {
            LOGGED.replace("@NAME@", name).replace("@REAL@", &tool(name).display().to_string())
        }))
    }

    /// The shim's directory: `age_tool`'s script for `age` and `age-keygen`,
    /// the fake plugin and `sw_vers`, filled in with these keys (each an
    /// identity and its recipient).
    fn make(
        (hybrid, se_point): (Vec<u8>, [u8; 33]),
        (pq_identity, pq_rec): (String, String),
        (x_identity, x_rec): (String, String),
        age_tool: impl Fn(&str) -> String,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("argv.log").display().to_string();
        let (se_rec, se_pq_rec) = (tag_recipient(&se_point), hybrid_recipient(&hybrid));
        for (name, script) in [
            ("age", age_tool("age")),
            ("age-keygen", age_tool("age-keygen")),
            ("age-plugin-se", FAKE_AGE_PLUGIN_SE.to_string()),
            ("sw_vers", "#!/bin/sh\necho \"${AI_ENV_SHIM_MACOS:-26.1}\"\n".to_string()),
        ] {
            let script = script
                .replace("@LOG@", &log)
                .replace("@PQ_IDENTITY@", &pq_identity)
                .replace("@PQ_REC@", &pq_rec)
                .replace("@X_IDENTITY@", &x_identity)
                .replace("@X_REC@", &x_rec)
                .replace("@SE_IDENTITY@", &stand_in_identity("AGE-PLUGIN-SE-1"))
                .replace("@SE_REC@", &se_rec)
                .replace("@SE_PQ_REC@", &se_pq_rec)
                .replace("@OTHER_REC@", &tag_recipient(&stand_in_point()))
                .replace("@OTHER_PQ_REC@", &tagpq_recipient());
            let path = dir.path().join(name);
            fs::write(&path, script).unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { dir, se_point, se_rec, se_pq_rec, pq_identity, pq_rec, x_identity, x_rec }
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

/// Gives `testkey` of [`fake_keystore`] the recovery recipient `recovery`, in
/// both files that name it.
fn give_recovery(dir: &Path, point: &[u8; 33], recovery: &str) {
    let key_dir = dir.join("keys/testkey");
    fs::write(key_dir.join("recipients.txt"), format!("{}\n{recovery}\n", tag_recipient(point))).unwrap();
    fs::write(key_dir.join("meta.toml"), keystore_meta(Some(recovery))).unwrap();
}

/// Adds a post-quantum key `name` to the fake keystore `dir` as `ai-env keygen`
/// makes one, with the recovery recipient `recovery`: its 1249 bytes, to seal
/// containers to.
fn add_pq_key(dir: &Path, name: &str, recovery: &str) -> Vec<u8> {
    let (key, point) = stand_in_hybrid();
    let (key_dir, entry) = (dir.join("keys").join(name), format!("ai-env: {name} recovery"));
    fs::create_dir_all(&key_dir).unwrap();
    fs::write(key_dir.join("identity.txt"), hybrid_identity(&key, &point)).unwrap();
    let recipients = format!("{}\n# recovery (Strongbox: {entry}):\n{recovery}\n", hybrid_recipient(&key));
    fs::write(key_dir.join("recipients.txt"), recipients).unwrap();
    fs::write(
        key_dir.join("meta.toml"),
        format!(
            "created = \"2026-12-23\"\naccess_control = \"none\"\n\
             recovery_recipient = \"{recovery}\"\nstrongbox_entry = \"{entry}\"\n"
        ),
    )
    .unwrap();
    key
}

/// A container around `age_file` (an age file's bytes).
fn container(age_file: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "AI_ENV=1\nAI_ENV_DATA={}\n",
        base64::engine::general_purpose::STANDARD.encode(age_file)
    )
}

/// The bytes in a container's `AI_ENV_DATA`: with the fake age, what it was
/// given to encrypt.
fn payload(container: &Path) -> Vec<u8> {
    use base64::Engine as _;
    let text = fs::read_to_string(container).unwrap();
    let data = text.lines().find_map(|l| l.strip_prefix("AI_ENV_DATA=")).expect("a container");
    base64::engine::general_purpose::STANDARD.decode(data).unwrap()
}

/// A container sealed to `point` as age 1.3 and age-plugin-se write it: one
/// `p256tag` stanza for that recipient (testkey's, `fake_keystore`).
fn sealed_to(point: &[u8; 33]) -> String {
    container(&age_file(&[p256tag_stanza(point)]))
}

/// A container that holds `n` bytes of plaintext, sealed to `key`
/// (`add_pq_key`) and its recovery identity as age 1.4.0 does it.
fn pq_sealed_to(key: &[u8], n: usize) -> String {
    let mut file = age_file(&[mlkem768p256tagv2_stanza(key), mlkem768x25519_stanza()]);
    file.truncate(file.len() - 64);
    file.extend(random_bytes(16 + n + 16)); // a nonce, the bytes, their tag
    container(&file)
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

/// A post-quantum key's file resolves by its tag, beside a classic key and
/// another post-quantum one: `which` and `info` without age, `show` with that
/// key's one identity.
#[test]
fn a_post_quantum_file_resolves_to_its_key() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    add_pq_key(&keystore, "other", &pq_recipient());
    let mine = add_pq_key(&keystore, "mine", &pq_recipient());
    fs::write(work.path().join(".env"), pq_sealed_to(&mine, 32)).unwrap();

    let out = run_ai_env(&shim, &keystore, work.path(), &["which"]);
    assert!(out.status.success(), "which: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "mine");
    let out = run_ai_env(&shim, &keystore, work.path(), &["info"]);
    let text = String::from_utf8_lossy(&out.stdout);
    for line in [
        "    [0] mlkem768p256tagv2  <- your key \"mine\" (post-quantum, Secure Enclave, Touch ID)\n",
        "    [1] mlkem768x25519  <- presumed recovery key (Strongbox: ai-env: mine recovery)\n",
    ] {
        assert!(text.contains(line), "{text}");
    }
    assert!(!shim.argv_log().lines().any(|l| l.starts_with("age ")), "no age spawned: {}", shim.argv_log());

    let out = run_ai_env(&shim, &keystore, work.path(), &["show"]);
    assert!(out.status.success(), "show: {}", String::from_utf8_lossy(&out.stderr));
    let log = shim.argv_log();
    let decrypts: Vec<&str> = log.lines().filter(|l| l.starts_with("age -d")).collect();
    assert_eq!(decrypts, [format!("age -d -i {}", keystore.join("keys/mine/identity.txt").display())]);
}

/// Post-quantum stanzas say what they are, and a file with none for a key
/// here is exit 4 before any age runs, with the recovery advice: the recovery
/// identity of the key it was sealed to opens it.
#[test]
fn a_foreign_post_quantum_file_exits_4_with_the_recovery_advice() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    add_pq_key(&keystore, "mine", &pq_recipient());
    for (kind, stanza, line) in [
        ("mlkem768p256tagv2", mlkem768p256tagv2_stanza(&stand_in_hybrid().0), "    [0] mlkem768p256tagv2  (post-quantum, Secure Enclave — no matching key in this keystore)\n"),
        ("mlkem768x25519", mlkem768x25519_stanza(), "    [0] mlkem768x25519  (post-quantum — unlabeled by design)\n"),
    ] {
        fs::write(work.path().join(".env"), container(&age_file(&[stanza]))).unwrap();
        let out = run_ai_env(&shim, &keystore, work.path(), &["which"]);
        assert_eq!(out.status.code(), Some(4), "{kind}: {}", String::from_utf8_lossy(&out.stderr));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("no key in your keystore can open this file"), "{kind}: {err}");
        assert!(err.contains("ai-env keys restore NAME --rekey .") && !err.contains("post-quantum"), "{kind}: {err}");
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
    give_recovery(&keystore, &mine, &x25519_recipient());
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
    // Self-test ran: an encrypt (-R) and a decrypt (-d -i /dev/fd/N) happened.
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

/// `keys restore --rekey DIR` re-encrypts containers the identity opens: the
/// payload alone, whatever else is in the file.
#[test]
fn restore_rekey_sweep_rewrites_containers() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    let before = format!("# our staging values\n{}# the end", sealed_to(&shim.se_point));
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
    // Shim round-trips bytes (decrypt=cat, encrypt=cat), so the payload is
    // unchanged too.
    assert_eq!(after, before);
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

/// age seals no file to a classic and a post-quantum recipient together, so
/// one of the other kind than the key's is refused before recipients.txt is
/// written and before age seals the probe, with what to ask for instead. One
/// of the key's own kind is added, and shown by its two ends.
#[test]
fn keys_add_recipient_takes_the_keys_own_kind_alone() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    add_pq_key(&keystore, "pqkey", &pq_recipient());
    let to_classic = "that is a post-quantum recipient, and key \"testkey\" is classic: age seals no file to both kinds";
    let to_hybrid = "that is a classic recipient, and key \"pqkey\" is post-quantum: age seals no file to both kinds";
    for (key, recipient, why, instead) in [
        ("testkey", tagpq_recipient(), to_classic, "(ai-env keys rotate testkey --rekey DIR)"),
        ("testkey", pq_recipient(), to_classic, "a classic recipient (age1tag1…, age1se1… or age1…)"),
        ("pqkey", x25519_recipient(), to_hybrid, "Ask the other person for a post-quantum one: age1pq1…"),
        ("pqkey", tag_recipient(&stand_in_point()), to_hybrid, "age1tagpq1… (ai-env keys show NAME)"),
        ("pqkey", bech32("age1se", &stand_in_point()), to_hybrid, "age1tagpq1… (ai-env keys show NAME)"),
    ] {
        let path = keystore.join("keys").join(key).join("recipients.txt");
        let before = fs::read_to_string(&path).unwrap();
        let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", key, &recipient]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains(why) && err.contains(instead) && err.contains(&format!("key {key:?} is unchanged")), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), before, "recipients.txt must be untouched");
    }
    let log = shim.argv_log();
    assert!(log.lines().all(|l| l == "age --version"), "only the version probe ran: {log}");

    for recipient in [pq_recipient(), tagpq_recipient()] {
        let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", "pqkey", &recipient]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(said.contains("added recipient to key \"pqkey\": age1") && !said.contains(&recipient), "{said}");
        let recipients = fs::read_to_string(keystore.join("keys/pqkey/recipients.txt")).unwrap();
        assert!(recipients.lines().any(|l| l == recipient), "whole in the file");
    }
}

/// `keys add-recipient` with another local key's enclave recipient, also in
/// its `age1se1…` form or a post-quantum one, names that key: files sealed
/// from then on match both. Any other tagged recipient is the other party's
/// hardware.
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
    add_pq_key(&keystore, "pqkey", &pq_recipient());
    let other_pq = add_pq_key(&keystore, "otherpq", &pq_recipient());

    let note = "does not affect this keystore's key resolution";
    for (key, recipient, collides) in [
        ("testkey", tag_recipient(&other), Some("otherkey")),
        ("testkey", bech32("age1se", &other), Some("otherkey")),
        ("testkey", tag_recipient(&stand_in_point()), None),
        ("testkey", bech32("age1se", &stand_in_point()), None),
        ("pqkey", hybrid_recipient(&other_pq), Some("otherpq")),
        ("pqkey", tagpq_recipient(), None),
    ] {
        let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "add-recipient", key, &recipient]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let warned = said.lines().find_map(|l| l.strip_prefix("WARNING: this is key \"")?.split_once("\"'s Secure Enclave recipient"));
        assert_eq!((warned.map(|(name, _)| name), said.contains(note)), (collides, collides.is_none()), "{said}");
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

/// Key `name` is the pair the shim's tools make: recipients.txt lists
/// `recipients` and nothing else, the identity file is the plugin's own, and
/// the recovery recipient (the second) counts as verified.
fn assert_pair(keystore: &Path, name: &str, recipients: [&str; 2]) {
    let read = |file: &str| fs::read_to_string(keystore.join("keys").join(name).join(file)).unwrap();
    let text = read("recipients.txt");
    let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert!(lines == recipients, "{name}'s recipients: {text}");
    let identity = read("identity.txt");
    assert!(identity.lines().any(|l| l.starts_with("# public key") && l.ends_with(recipients[0])), "{identity}");
    let meta = read("meta.toml");
    assert!(meta.contains(&format!("recovery_recipient = \"{}\"\n", recipients[1])), "{meta}");
    assert!(meta.contains("recovery_verified"), "the paste counts as verification: {meta}");
}

/// The calls that made keys, in order: `age-keygen -pq` and the plugin's
/// keygen (its `--help` makes none).
fn makings(shim: &Shim) -> Vec<String> {
    let made = |l: &&str| *l == "age-keygen -pq" || l.contains("--access-control=");
    shim.argv_log().lines().filter(made).map(str::to_owned).collect()
}

/// `keygen` makes a post-quantum pair: age-keygen and the plugin are each asked
/// for one by name, the recovery identity first. It is shown once, with its
/// length; a paste that lacks its last character, or is another identity, is
/// asked for again; and age sealed a probe to the finished recipients.txt,
/// which the pasted identity opened.
#[test]
fn keygen_makes_a_post_quantum_pair() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let cut = &shim.pq_identity[..shim.pq_identity.len() - 1];
    let pastes = format!("{cut}\n{}\n{}\n", shim.x_identity, shim.pq_identity);
    let out = run_ai_env_stdin(&shim, &keystore, work.path(), &["keygen", "k1"], &pastes);
    let (said, err) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{err}");
    assert_eq!(said.matches(&shim.pq_identity).count(), 1, "the identity is shown once");
    assert!(said.contains("line above (77 characters)"), "its length, to check a paste by");
    assert!(said.contains("created post-quantum key \"k1\" (access control: any-biometry-or-passcode)"), "{said}");
    assert!(!said.contains(&shim.se_pq_rec) && said.contains("(whole: ai-env keys show k1)"), "the recipient's ends");
    assert!(err.contains("that is not a valid AGE-SECRET-KEY line") && err.contains("that identity does not match the one shown above"), "{err}");

    assert_pair(&keystore, "k1", [&shim.se_pq_rec, &shim.pq_rec]);
    assert_eq!(fs::read_to_string(keystore.join("default")).unwrap(), "k1");
    let key_dir = keystore.join("keys/k1");
    let enclave = format!(
        "age-plugin-se keygen --access-control=any-biometry-or-passcode --recipient-type=tag --pq -o {}",
        key_dir.join("identity.txt").display()
    );
    assert_eq!(makings(&shim), ["age-keygen -pq", enclave.as_str()]);
    let log = shim.argv_log();
    let last: Vec<&str> = log.lines().rev().take(2).collect();
    assert_eq!(last[1], format!("age -e -R {}", key_dir.join("recipients.txt").display()), "{log}");
    assert!(last[0].starts_with("age -d -i "), "{log}");
    assert!(!log.contains("AGE-SECRET-KEY"), "no secrets in argv: {log}");

    // Without a recovery identity (testing only) the enclave key is post-quantum too, and age-keygen is not asked.
    let out = run_ai_env_stdin(&shim, &keystore, work.path(), &["keygen", "k2", "--no-recovery"], "");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("has NO recovery identity"));
    let recipients = fs::read_to_string(keystore.join("keys/k2/recipients.txt")).unwrap();
    assert!(recipients.lines().filter(|l| !l.starts_with('#')).eq([&shim.se_pq_rec]), "{recipients}");
    assert_eq!(makings(&shim).len(), 3, "the plugin's keygen alone");

    // The list says each key's kind.
    fake_keystore(&keystore);
    let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "list"]);
    let list = String::from_utf8_lossy(&out.stdout);
    for (name, kind) in [("k1", "post-quantum"), ("k2", "post-quantum"), ("testkey", "classic")] {
        let row = list.lines().find(|l| l.contains(name)).unwrap_or_default();
        assert_eq!(row.split_whitespace().skip_while(|w| *w == "*").nth(1), Some(kind), "{list}");
        let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "show", name]);
        assert!(String::from_utf8_lossy(&out.stdout).contains(&format!("\nkind     : {kind}\n")), "{name}");
    }
}

/// What a new key needs is checked before anything exists: no keystore, no
/// enclave key, no identity shown or asked for. `keys restore --new-recovery`
/// makes a key of the same kind, so it needs the same.
#[test]
fn a_new_key_is_refused_before_anything_exists() {
    let cases: [(&[(&str, &str)], &str); 5] = [
        (&[("AI_ENV_SHIM_AGE_VERSION", "v1.3.2")], "age v1.3.2 is too old: ai-env needs age 1.4.0 or newer"),
        (&[("AI_ENV_SHIM_PLUGIN_VERSION", "v0.2.1")], "age-plugin-se 0.2.1 is too old: with it Touch ID opens no file that age 1.4.0 or newer seals — install 0.3.0 or newer"),
        (&[("AI_ENV_SHIM_PLUGIN_VERSION", ""), ("AI_ENV_SHIM_PLUGIN", "no-pq")], "the installed age-plugin-se makes no post-quantum keys (its `keygen --help` does not name --pq) — install 0.3.0 or newer"),
        (&[("AI_ENV_SHIM_MACOS", "15.6.1")], "a post-quantum Secure Enclave key needs macOS 26 or newer, and this Mac has 15.6 — update macOS (nothing was created; until then "),
        (&[("AI_ENV_SHIM_KEYGEN", "classic")], "age-keygen -pq printed no post-quantum identity"),
    ];
    for (envs, why) in cases {
        for args in [&["keygen", "k1"][..], &["keys", "restore", "k1", "--new-recovery", "--rekey", "."]] {
            let shim = Shim::new();
            let work = tempfile::tempdir().unwrap();
            let keystore = work.path().join("ks");
            let old = sealed_to(&stand_in_point());
            fs::write(work.path().join(".env"), &old).unwrap();
            let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), args, &format!("{}\n", shim.x_identity), envs);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?} {envs:?}: {err}");
            assert!(err.contains(why) && !err.contains("Paste the"), "{args:?} {envs:?}: {err}");
            assert!(!String::from_utf8_lossy(&out.stdout).contains("AGE-SECRET-KEY"), "{args:?} {envs:?}: nothing shown");
            assert!(!keystore.exists(), "{args:?} {envs:?}: nothing created, not even the keystore");
            assert!(!shim.argv_log().contains("--access-control="), "{args:?} {envs:?}: no enclave key: {}", shim.argv_log());
            assert_eq!(fs::read_to_string(work.path().join(".env")).unwrap(), old, "{args:?} {envs:?}: no file touched");
        }
    }
}

/// An enclave key that is not what ai-env asked for is removed at once, with
/// what is wrong: no recovery identity is shown for it, and the name is free
/// for the next try.
#[test]
fn an_enclave_key_ai_env_cannot_use_is_removed() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let unusable = "age-plugin-se made no key ai-env can use: ";
    for (fault, why) in [
        ("fails", "age-plugin-se keygen failed: age-plugin-se: error: shim keygen failure".to_string()),
        ("writes-nothing", format!("{unusable}cannot read ")),
        ("no-pq-line", format!("{unusable}its identity file has 0 `# public key (post-quantum): …` lines, not one")),
        ("two-pq-lines", format!("{unusable}its identity file has 2 `# public key (post-quantum): …` lines, not one")),
        ("other-printed", format!("{unusable}it printed the public key \"age1tagpq1")),
        ("other-point", format!("{unusable}its two public keys are not of one P-256 key")),
    ] {
        let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), &["keygen", "k1"], "", &[("AI_ENV_SHIM_PLUGIN", fault)]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{fault}: {err}");
        assert!(err.contains(&why), "{fault}: {err}");
        if fault != "fails" {
            assert!(err.contains("nothing was created") && err.contains("brew upgrade age-plugin-se"), "{fault}: {err}");
        }
        assert!(!keystore.join("keys/k1").exists() && !keystore.join("default").exists(), "{fault}: removed");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("AGE-SECRET-KEY"), "{fault}: no identity shown");
    }
    let out = run_ai_env_stdin(&shim, &keystore, work.path(), &["keygen", "k1"], &format!("{}\n", shim.pq_identity));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// No key is left that could lose a file: one whose probe the pasted identity
/// does not open is removed, and so is one age does not seal to as a pair,
/// though it sealed to the recovery identity alone.
#[test]
fn a_key_that_is_not_proven_is_removed() {
    for fault in [("AI_ENV_SHIM_FAIL_ENCRYPT", "1"), ("AI_ENV_SHIM_FAIL_ENCRYPT", "pair"), ("AI_ENV_SHIM_FAIL_DECRYPT", "1")] {
        for args in [&["keygen", "k1"][..], &["keys", "restore", "k1"]] {
            let shim = Shim::new();
            let work = tempfile::tempdir().unwrap();
            let keystore = work.path().join("ks");
            let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), args, &format!("{}\n", shim.pq_identity), &[fault]);
            assert_eq!(out.status.code(), Some(1), "{args:?} {fault:?}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(makings(&shim).len(), if args[0] == "keygen" { 2 } else { 1 }, "{args:?} {fault:?}: it was made");
            assert!(!keystore.join("keys/k1").exists() && !keystore.join("default").exists(), "{args:?} {fault:?}: removed");
        }
    }
}

/// `keys restore` makes a pair of the pasted identity's kind and says which:
/// age seals to no other. Below macOS 26, where the enclave makes no
/// post-quantum key, a classic one is still restored; a post-quantum one is
/// refused after its paste and before anything is created, with the way to open
/// the files all the same.
#[test]
fn keys_restore_makes_a_pair_of_its_recovery_identitys_kind() {
    for macos in ["26.1", "15.6"] {
        let shim = Shim::new();
        let work = tempfile::tempdir().unwrap();
        let keystore = work.path().join("ks");
        let restore = |name: &str, identity: &str| {
            let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), &["keys", "restore", name], &format!("{identity}\n"), &[("AI_ENV_SHIM_MACOS", macos)]);
            let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            (out.status.code(), text(&out.stdout), text(&out.stderr))
        };
        let (code, said, err) = restore("old", &shim.x_identity);
        assert_eq!(code, Some(0), "macOS {macos}: {err}");
        assert_pair(&keystore, "old", [&shim.se_rec, &shim.x_rec]);
        assert!(said.contains("The pair is classic, as its recovery identity is") && said.contains("ai-env keys rotate old --rekey DIR\n"), "{said}");
        let made = makings(&shim);
        assert!(made.len() == 1 && !made[0].contains("--pq"), "a classic enclave key: {made:?}");

        let (code, said, err) = restore("new", &shim.pq_identity);
        if macos == "26.1" {
            assert_eq!(code, Some(0), "{err}");
            assert_pair(&keystore, "new", [&shim.se_pq_rec, &shim.pq_rec]);
            assert!(said.contains("The pair is post-quantum: the enclave key and the recovery identity.") && !said.contains("rotate"), "{said}");
            assert!(makings(&shim)[1].contains(" --recipient-type=tag --pq -o "), "{:?}", makings(&shim));
        } else {
            assert_eq!(code, Some(1), "{err}");
            assert!(err.contains("needs macOS 26 or newer, and this Mac has 15.6") && err.contains("nothing was created"), "{err}");
            assert!(err.contains("this recovery identity opens its files without a key: ai-env decrypt -i IDENTITY_FILE"), "{err}");
            assert!(!keystore.join("keys/new").exists() && makings(&shim).len() == 1, "nothing created");
        }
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
    give_recovery(&keystore, &mine, &shim.x_rec);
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

/// F5 guard: in sweep-only mode an identity that is not the key's may be its own
/// from before a `--new-recovery`, or that of a key on another Mac: the files it
/// opens are listed, and only a `yes` moves them. It is never called wrong,
/// counts as no drill of the key's own, and takes no file that another key here
/// opens. A post-quantum one, here another key's, moves nothing to a classic key.
#[test]
fn restore_sweep_only_takes_an_older_identity_and_no_other_keys() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    // testkey expects a recipient the shim's age-keygen -y will NOT derive.
    let mine = fake_keystore(&keystore);
    give_recovery(&keystore, &mine, &x25519_recipient());
    let theirs = add_pq_key(&keystore, "other", &shim.pq_rec);
    let [old, others] = ["old.env", "others.env"].map(|name| work.path().join(name));
    fs::write(&old, sealed_to(&stand_in_point())).unwrap();
    fs::write(&others, pq_sealed_to(&theirs, 32)).unwrap();
    let read = || [&old, &others].map(|path| fs::read_to_string(path).unwrap());
    let before = read();
    let sweep = |identity: &str| {
        let out = run_ai_env_stdin(&shim, &keystore, work.path(), &["keys", "restore", "testkey", "--rekey", "."], identity);
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };

    let (code, _, err) = sweep(&format!("{}\n", shim.pq_identity));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("that identity is post-quantum, and key \"testkey\" is classic") && err.contains("(nothing was changed)"), "{err}");
    assert!(err.contains("Key \"other\" here has this recovery identity. For its files: ai-env keys restore other --rekey DIR") && !err.contains("forget"), "{err}");
    assert_eq!(read(), before, "nothing touched");

    for answer in ["", "no", "y"] {
        let (code, said, err) = sweep(&format!("{}\n{answer}\n", shim.x_identity));
        assert_eq!(code, Some(1), "{answer:?}: {err}");
        assert!(said.contains("this is not the recovery identity key \"testkey\" has now") && said.contains("ai-env does not know it as an earlier one"), "{said}");
        assert!(err.contains("It opens:\n  ./old.env\nRe-encrypted, they open with key \"testkey\"") && err.contains("NO LONGER with the identity you pasted"), "{err}");
        assert!(err.contains("Re-encrypt these 1 file(s)? Type yes: ") && err.contains("nothing was changed") && !err.contains("re-encrypted ./"), "{err}");
        assert!(!said.contains("WRONG") && !err.contains("WRONG"), "{said}{err}");
    }
    let (code, said, err) = sweep(&format!("{}\nyes\n", shim.x_identity));
    assert_eq!(code, Some(0), "{err}");
    assert!(said.contains("re-encrypted 1 file(s) to key \"testkey\" (1 skipped, 0 failed)") && err.contains("re-encrypted ./old.env to key \"testkey\""), "{said}{err}");
    assert!(err.contains("skipping ./others.env — belongs to key \"other\", not \"testkey\""), "{err}");
    assert_eq!(read()[1], before[1], "the other key's file as it was");
    let meta = fs::read_to_string(keystore.join("keys/testkey/meta.toml")).unwrap();
    assert!(!meta.contains("recovery_verified"), "no drill of the key's own: {meta}");
}

/// F6: `--new-recovery --rekey` pastes the OLD identity for the sweep and
/// still runs the full fresh ceremony for the new one. The new pair is
/// post-quantum, whatever the old identity is; its Strongbox entry has a name
/// of its own, as the old one still opens every file the sweep did not reach.
#[test]
fn restore_new_recovery_with_rekey_sweeps() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    fs::write(work.path().join(".env"), sealed_to(&shim.se_point)).unwrap();

    // Line 1: the OLD identity (sweep). Line 2: the answer for the files it
    // opens. Line 3: the ceremony paste-back of the NEW identity the shim's
    // age-keygen "generated".
    let out = run_ai_env_stdin(
        &shim,
        &keystore,
        work.path(),
        &["keys", "restore", "rkey", "--new-recovery", "--rekey", "."],
        &format!("{}\nyes\n{}\n", shim.x_identity, shim.pq_identity),
    );
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stderr: {}\nstdout: {said}", String::from_utf8_lossy(&out.stderr));
    assert_pair(&keystore, "rkey", [&shim.se_pq_rec, &shim.pq_rec]);
    assert!(said.contains("Keep the old Strongbox entry too"), "{said}");
    let entry = |name: &str| format!("Create a Strongbox entry named:  ai-env: {name} recovery (…{})\n", &shim.pq_rec[shim.pq_rec.len() - 8..]);
    assert!(said.contains(&entry("rkey")), "{said}");
    assert!(said.contains("open only with the OLD recovery\nidentity: for each such directory, run ai-env keys restore rkey --rekey DIR\nand paste the OLD identity\n"), "{said}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("re-encrypted"),
        "the OLD identity drove the sweep"
    );
    assert!(!shim.argv_log().contains("AGE-SECRET-KEY"), "no secrets in argv");

    // Without --rekey the old identity is not asked for, and what it is still for is said.
    let out = run_ai_env_stdin(&shim, &keystore, work.path(), &["keys", "restore", "other", "--new-recovery"], &format!("{}\n", shim.pq_identity));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_pair(&keystore, "other", [&shim.se_pq_rec, &shim.pq_rec]);
    assert!(said.contains(&entry("other")), "{said}");
    assert!(said.contains("files encrypted before now open only with the OLD recovery identity. To re-encrypt\nthem, run ai-env keys restore other --rekey DIR and paste the OLD identity\n"), "{said}");
    assert!(!said.contains("forget"), "a file sealed since would be lost with the key: {said}");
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
    assert!(stdout.contains("WARNING: the pasted identity opened NONE of the 1 container(s) under ."), "loud when nothing was re-encrypted: {stdout}");
    assert!(stdout.contains("sealed to an earlier or later recovery identity of\n\"rkey\". Keep this one. If it is not \"rkey\"'s, make the key again from the right one:\nai-env keys forget rkey --yes, then ai-env keys restore rkey --rekey DIR."), "{stdout}");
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
    assert!(texts.iter().any(|t| t.starts_with("age v1.4.0")), "{texts:?}");
    assert!(texts.iter().any(|t| t.starts_with("keystore: ")), "{texts:?}");
    assert!(texts.iter().any(|t| t.starts_with("key testkey")), "{texts:?}");
    assert!(texts.contains(&".env is encrypted"), "{texts:?}");
    assert!(!shim.argv_log().contains("-d "), "doctor must never decrypt: {}", shim.argv_log());
}

/// C1: `doctor --json` carries the stanza-types row: ok with the age and the
/// plugin it was checked against, a warning naming `-k NAME` with a newer age
/// (v1.5.0) or plugin, never a failure (the exit is the same each time, and
/// follows the exit field). A plugin that names no version is not compared.
/// Excluded from `bridge` builds, as the test above.
#[cfg(not(feature = "bridge"))]
#[test]
fn doctor_stanza_types_row_warns_for_newer_tools_and_never_fails() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fake_keystore(&keystore);
    let checked = "stanza types checked against age 1.4.0 and age-plugin-se 0.3.0";
    let newer = |what: &str| format!("{checked}; installed {what} is newer  <- if ai-env finds no key for a file, pass -k NAME");
    let mut exits = Vec::new();
    for (tool, version, tag, text) in [
        ("AI_ENV_SHIM_AGE_VERSION", "v1.4.0", "ok", checked.to_string()),
        ("AI_ENV_SHIM_AGE_VERSION", "v1.5.0", "warn", newer("age 1.5.0")),
        ("AI_ENV_SHIM_PLUGIN_VERSION", "v0.4.0", "warn", newer("age-plugin-se 0.4.0")),
        ("AI_ENV_SHIM_PLUGIN_VERSION", "", "ok", format!("{checked} (installed age-plugin-se: version unknown, not compared)")),
    ] {
        let out = run_ai_env_env(&shim, &keystore, work.path(), &["doctor", "--json"], &[(tool, version)]);
        assert_eq!(doctor_rows(&out, "stanza types"), [serde_json::json!({"tag": tag, "text": text})], "{tool}={version}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let code = out.status.code().expect("exit code");
        assert_eq!(Some(i64::from(code)), v["exit"].as_i64(), "{tool}={version}: {v}");
        exits.push(code);
    }
    assert!(exits.iter().all(|e| *e == exits[0]), "the warning changes no exit: {exits:?}");
    // The plugin is asked what it is, never for a key.
    let log = shim.argv_log();
    let asked = |l: &&str| l.starts_with("age-plugin-se");
    assert!(log.lines().filter(asked).all(|l| ["age-plugin-se --version", "age-plugin-se keygen --help"].contains(&l)), "{log}");
}

/// The `doctor --json` rows whose text starts with `prefix`.
#[cfg(not(feature = "bridge"))]
fn doctor_rows(out: &std::process::Output, prefix: &str) -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("not JSON ({e})"));
    let rows = v["rows"].as_array().expect("rows");
    rows.iter().filter(|r| r["text"].as_str().is_some_and(|t| t.starts_with(prefix))).cloned().collect()
}

/// The doctor names what keeps a key from being post-quantum, and the way out:
/// an age or a plugin too old, a plugin or a macOS that makes no such key, a
/// classic key, a key age seals nothing to. With none of them there is no such
/// row. Excluded from `bridge` builds, as the tests above.
#[cfg(not(feature = "bridge"))]
#[test]
fn doctor_names_what_stands_in_the_way_of_post_quantum_keys() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    add_pq_key(&keystore, "mine", &pq_recipient());
    let doctor = |envs: &[(&str, &str)]| run_ai_env_env(&shim, &keystore, work.path(), &["doctor", "--json"], envs);
    let row = |tag: &str, text: &str| serde_json::json!({"tag": tag, "text": text});

    let fine = doctor(&[]);
    assert_eq!(doctor_rows(&fine, "age v1.4.0"), [row("ok", "age v1.4.0")]);
    assert_eq!(doctor_rows(&fine, "age-plugin-se"), [row("ok", "age-plugin-se")]);
    assert!(doctor_rows(&fine, "a post-quantum").is_empty() && doctor_rows(&fine, "key ").len() == 1);

    let install = "install 0.3.0 or newer: brew upgrade age-plugin-se";
    for (envs, prefix, want) in [
        (("AI_ENV_SHIM_AGE_VERSION", "v1.3.2"), "age: ", row("no", "age: age v1.3.2 is too old: ai-env needs age 1.4.0 or newer, and age-plugin-se 0.3.0 or newer to open what it seals — run: brew upgrade age age-plugin-se")),
        (("AI_ENV_SHIM_PLUGIN_VERSION", "v0.2.1"), "age-plugin-se", row("no", &format!("age-plugin-se  <- age-plugin-se 0.2.1 is too old: with it Touch ID opens no file that age 1.4.0 or newer seals — {install}"))),
        (("AI_ENV_SHIM_PLUGIN", "no-pq"), "age-plugin-se", row("no", &format!("age-plugin-se  <- age-plugin-se 0.3.0 makes no post-quantum keys (its `keygen --help` does not name --pq) — {install}"))),
        (("AI_ENV_SHIM_MACOS", "15.6.1"), "a post-quantum", row("warn", "a post-quantum Secure Enclave key needs macOS 26 or newer, and this Mac has 15.6  <- ai-env keygen waits for it; the keys you have keep working with age-plugin-se 0.3.0 or newer")),
    ] {
        assert_eq!(doctor_rows(&doctor(&[envs]), prefix), [want], "{envs:?}");
    }

    fake_keystore(&keystore);
    let stray = x25519_recipient();
    let path = keystore.join("keys/mine/recipients.txt");
    fs::write(&path, fs::read_to_string(&path).unwrap() + &stray + "\n").unwrap();
    let out = doctor(&[]);
    assert_eq!(doctor_rows(&out, "key testkey is"), [row("warn", "key testkey is classic: a future quantum computer could open its files  <- ai-env keys rotate testkey --rekey DIR")]);
    let mixed = format!(
        "key mine: this key is post-quantum, but {} lists a classic recipient ({stray}): age seals no file to both kinds, so nothing is sealed with it until that line is taken out",
        path.display()
    );
    assert_eq!(doctor_rows(&out, "key mine:"), [row("no", &mixed)]);
}

/// With no key, the doctor's fix is `ai-env keygen NAME`. Excluded from
/// `bridge` builds, as the tests above.
#[cfg(not(feature = "bridge"))]
#[test]
fn doctor_without_keys_names_keygen() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    fs::create_dir_all(&keystore).unwrap();
    let out = run_ai_env(&shim, &keystore, work.path(), &["doctor", "--json"]);
    assert_eq!(doctor_rows(&out, "no keys"), [serde_json::json!({"tag": "no", "text": "no keys — run: ai-env keygen NAME"})]);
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
        &format!("{}\nyes\n{}\n", shim.x_identity, shim.pq_identity),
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

/// What a file may hold follows its key: 45,870 bytes for a post-quantum pair,
/// 46 KiB for a classic one. `encrypt` seals that much, warns that it is near,
/// and refuses a byte more with the file as it was.
#[test]
fn encrypt_holds_a_file_to_its_keys_limit() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let point = fake_keystore(&keystore);
    give_recovery(&keystore, &point, &x25519_recipient());
    add_pq_key(&keystore, "mine", &pq_recipient());
    let file = work.path().join(".env");
    for (key, limit) in [("mine", 45_870), ("testkey", 47_104)] {
        let plain = |n: usize| format!("A={}\n", "x".repeat(n - 3));
        fs::write(&file, plain(limit + 1)).unwrap();
        let out = run_ai_env(&shim, &keystore, work.path(), &["encrypt", "-k", key]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{key}: {err}");
        assert!(err.contains(&format!(".env is {} bytes; a file sealed to key {key:?} holds at most {limit} ", limit + 1)), "{err}");
        assert_eq!(fs::read_to_string(&file).unwrap(), plain(limit + 1), "{key}: the file as it was");

        fs::write(&file, plain(limit)).unwrap();
        let out = run_ai_env(&shim, &keystore, work.path(), &["encrypt", "-k", key]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{key}: {err}");
        assert!(err.contains(&format!("is {limit} bytes — approaching the {limit} a file sealed to key {key:?} holds")), "{err}");
        assert_eq!(payload(&file), plain(limit).as_bytes(), "{key}: sealed whole");
    }
}

/// A sweep names the files too large for their key before the first Touch ID,
/// leaves them sealed as they are and does the rest: `rekey`, and the
/// recovery sweep of `keys restore`, whose one paste opens every file.
#[test]
fn a_sweep_leaves_files_too_large_for_their_key_as_they_are() {
    for args in [&["rekey", "."][..], &["keys", "restore", "mine", "--rekey", "."]] {
        let shim = Shim::new();
        let work = tempfile::tempdir().unwrap();
        let keystore = work.path().join("ks");
        let key = add_pq_key(&keystore, "mine", &shim.pq_rec);
        let (large, fits) = (work.path().join("large.env"), work.path().join("fits.env"));
        fs::write(&large, pq_sealed_to(&key, 45_871)).unwrap();
        fs::write(&fits, pq_sealed_to(&key, 45_870)).unwrap();
        let before = [fs::read_to_string(&large).unwrap(), fs::read_to_string(&fits).unwrap()];

        let out = run_ai_env_stdin(&shim, &keystore, work.path(), args, &format!("{}\n", shim.pq_identity));
        let (said, err) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "{args:?}: {err}");
        let skipped = "skipping ./large.env — it holds 45871 bytes, and a file sealed to key \"mine\" holds at most 45870: it stays sealed as it is until you split it";
        let at = |text: &str| err.find(text).unwrap_or_else(|| panic!("{args:?}: no {text:?}: {err}"));
        assert!(at(skipped) < at("re-encrypted ./fits.env"), "{args:?}: named first: {err}");
        assert_eq!(fs::read_to_string(&large).unwrap(), before[0], "{args:?}: as it was");
        assert_eq!(fs::read_to_string(&fits).unwrap(), before[1], "{args:?}: the fake age's bytes are the same");
        // The recovery identity opens a probe first: the drill.
        let opened = if args[0] == "keys" { 2 } else { 1 };
        assert_eq!(shim.argv_log().lines().filter(|l| l.starts_with("age -d")).count(), opened, "{args:?}: opened once");
        if args[0] == "keys" {
            assert!(said.contains("re-encrypted 1 file(s) to key \"mine\" (0 skipped, 0 failed)"), "{said}");
            assert!(said.contains("1 file(s) named above are too large for key \"mine\" and stay sealed as they were"), "{said}");
        }
    }
}

/// A classic line in a post-quantum key's recipients.txt, whoever added it,
/// seals nothing, beside the pair or alone, whatever AGE_PQC_REQUIRED ai-env
/// was started with: `encrypt` leaves the file as it was, and the commands
/// that would ask for a Touch ID or a paste first refuse before it.
#[test]
fn a_stray_classic_line_in_a_post_quantum_keys_recipients_seals_nothing() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let key = add_pq_key(&keystore, "mine", &shim.pq_rec);
    let path = keystore.join("keys/mine/recipients.txt");
    let pair = fs::read_to_string(&path).unwrap();
    let stray = x25519_recipient();
    let why = format!("this key is post-quantum, but {} lists a classic recipient ({stray}): age seals no file to both kinds", path.display());
    fs::write(work.path().join("sealed.env"), pq_sealed_to(&key, 32)).unwrap();
    let sealed = fs::read_to_string(work.path().join("sealed.env")).unwrap();
    for lines in [format!("{pair}{stray}\n"), format!("{stray}\n")] {
        fs::write(&path, &lines).unwrap();
        for inherited in ["ALLOW_INSECURE", "ALLOW_ONLY_DECRYPT"] {
            fs::write(work.path().join(".env"), "SECRET=x\n").unwrap();
            let args = ["encrypt", "-k", "mine", "--force"];
            let out = run_ai_env_env(&shim, &keystore, work.path(), &args, &[("AGE_PQC_REQUIRED", inherited), ("AGE_PQC_WARNINGS", "VERBOSE")]);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{err}");
            assert!(err.contains(&why), "{err}");
            // Beside the pair it is age that refuses; without the pair ai-env does not even ask it.
            assert_eq!(err.contains("age: error: refusing to encrypt to recipients that are not post-quantum"), lines.contains(&pair), "{err}");
            assert_eq!(fs::read_to_string(work.path().join(".env")).unwrap(), "SECRET=x\n", "the file as it was");
        }
        fs::remove_file(work.path().join(".env")).unwrap();
        for args in [&["rekey", "."][..], &["keys", "restore", "mine", "--rekey", "."], &["verify-recovery", "mine"]] {
            let out = run_ai_env_stdin(&shim, &keystore, work.path(), args, &format!("{}\n", shim.pq_identity));
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
            assert!(err.contains(&why) && !err.contains("Paste the"), "{args:?}: {err}");
        }
        assert_eq!(fs::read_to_string(work.path().join("sealed.env")).unwrap(), sealed, "no sealed file touched");
    }
    assert!(!shim.argv_log().lines().any(|l| l.starts_with("age -d")), "nothing was opened: {}", shim.argv_log());
}

/// age 1.4.0 warns about every file it seals to a classic recipient. A command
/// over a classic key's files says it once, with the key's name and the
/// command that replaces it, and works as before, also when ai-env was
/// started with an AGE_PQC_REQUIRED that would forbid it. A post-quantum key's
/// files earn no such line.
#[test]
fn a_classic_keys_files_earn_one_warning_per_command() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let point = fake_keystore(&keystore);
    give_recovery(&keystore, &point, &x25519_recipient());
    let key = add_pq_key(&keystore, "mine", &pq_recipient());
    let warning = "warning: key \"testkey\" is classic: a future quantum computer could open the files sealed to it — ai-env keys rotate testkey --rekey DIR replaces it\n";
    let run = |args: &[&str], dir: &Path| {
        let out = run_ai_env_env(&shim, &keystore, dir, args, &[("AGE_PQC_REQUIRED", "ALLOW_ONLY_DECRYPT")]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {err}");
        err
    };
    let (classic, hybrid) = (work.path().join("classic"), work.path().join("hybrid"));
    for (dir, sealed) in [(&classic, sealed_to(&point)), (&hybrid, pq_sealed_to(&key, 32))] {
        fs::create_dir(dir).unwrap();
        for i in 0..3 {
            fs::write(dir.join(format!("{i}.env")), &sealed).unwrap();
        }
    }
    let err = run(&["rekey", "."], &classic);
    assert_eq!((err.matches("re-encrypted").count(), err.matches(warning).count(), err.matches("quantum").count()), (3, 1, 1), "{err}");
    let err = run(&["rekey", "."], &hybrid);
    assert_eq!((err.matches("re-encrypted").count(), err.matches("quantum").count()), (3, 0), "{err}");
    for (key, dir, times) in [("testkey", &classic, 1), ("mine", &hybrid, 0)] {
        fs::write(dir.join(".env"), "SECRET=x\n").unwrap();
        let err = run(&["encrypt", "-k", key], dir);
        assert_eq!(err.matches("quantum").count(), times, "{key}: {err}");
    }
}

/// Nothing is sealed with a key whose recipients.txt lost one of the key's own
/// two recipients: files that had both would keep one way in, or none that
/// works here. `encrypt` leaves its file; the recovery sweep and the drill
/// refuse before the paste and record no drill; `rekey` leaves that key's
/// files, does the other keys' and says so with exit 1; the doctor has a
/// `[NO ]` row instead of an `ok` one.
#[test]
fn a_key_that_lost_a_recipient_of_its_own_seals_nothing() {
    for (lost, why) in [(0, "own Secure Enclave key, so Touch ID would open nothing sealed with it"), (1, "own recovery identity, so that identity would open nothing sealed with it")] {
        let shim = Shim::new();
        let work = tempfile::tempdir().unwrap();
        let keystore = work.path().join("ks");
        let (mine, other) = (add_pq_key(&keystore, "mine", &shim.pq_rec), add_pq_key(&keystore, "other", &pq_recipient()));
        let path = keystore.join("keys/mine/recipients.txt");
        let text = fs::read_to_string(&path).unwrap();
        let own: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        fs::write(&path, text.replace(own[lost], &pq_recipient())).unwrap(); // a server's instead
        let [sealed, others, plain] = ["sealed.env", "others.env", ".env"].map(|name| work.path().join(name));
        fs::write(&sealed, pq_sealed_to(&mine, 32)).unwrap();
        fs::write(&others, pq_sealed_to(&other, 32)).unwrap();
        let before = fs::read_to_string(&sealed).unwrap();
        let run = |args: &[&str]| {
            let out = run_ai_env_stdin(&shim, &keystore, work.path(), args, &format!("{}\n", shim.pq_identity));
            (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
        };

        fs::write(&plain, "SECRET=x\n").unwrap();
        for args in [&["encrypt", "-k", "mine"][..], &["encrypt", "-k", "mine", "--force"], &["keys", "restore", "mine", "--rekey", "."], &["verify-recovery", "mine"]] {
            let (code, err) = run(args);
            assert_eq!(code, Some(1), "{args:?}: {err}");
            assert!(err.contains(why) && !err.contains("Paste the"), "{args:?}: {err}");
        }
        assert_eq!(fs::read_to_string(&plain).unwrap(), "SECRET=x\n", "still there");
        assert_eq!(fs::read_to_string(&sealed).unwrap(), before, "no sweep");
        assert!(!fs::read_to_string(keystore.join("keys/mine/meta.toml")).unwrap().contains("recovery_verified"), "no drill");

        let (code, err) = run(&["rekey", "."]);
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains("skipping ./sealed.env — ") && err.contains(why), "{err}");
        assert!(err.contains("re-encrypted ./others.env with key \"other\"") && err.contains("1 file(s) stay as they were: put their key right"), "{err}");
        assert_eq!(fs::read_to_string(&sealed).unwrap(), before, "it keeps both ways in");
        #[cfg(not(feature = "bridge"))]
        {
            let rows = doctor_rows(&run_ai_env(&shim, &keystore, work.path(), &["doctor", "--json"]), "key mine");
            assert!(rows.len() == 1 && rows[0]["tag"] == "no" && rows[0]["text"].as_str().unwrap().contains(why), "{rows:?}");
        }

        // The file as it was: all of it works again.
        fs::write(&path, &text).unwrap();
        for args in [&["encrypt", "-k", "mine"][..], &["keys", "restore", "mine", "--rekey", "."], &["verify-recovery", "mine"]] {
            let (code, err) = run(args);
            assert_eq!(code, Some(0), "{args:?}: {err}");
        }
    }
}

/// A server's or a teammate's recipient is no recovery identity: a key made
/// without one still needs `--force` to replace a plaintext file.
#[test]
fn a_key_without_recovery_stays_one_when_a_recipient_is_added() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let run = |args: &[&str]| run_ai_env_stdin(&shim, &keystore, work.path(), args, "");
    assert!(run(&["keygen", "k1", "--no-recovery"]).status.success());
    assert!(run(&["keys", "add-recipient", "k1", &pq_recipient(), "--label", "server"]).status.success());
    fs::write(work.path().join(".env"), "A=1\n").unwrap();
    let out = run(&["encrypt"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(1) && err.contains("key \"k1\" has no recovery identity"), "{err}");
    assert!(run(&["encrypt", "--force"]).status.success());
}

/// With an age-plugin-se older than 0.3.0 Touch ID opens nothing age seals
/// now. What seals existing files again refuses before it opens one; `encrypt`
/// says so and works, as the recovery identity opens the file. Where Homebrew
/// has no newer one, that is said too.
#[test]
fn an_old_plugin_seals_no_existing_file_again() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let point = fake_keystore(&keystore);
    give_recovery(&keystore, &point, &shim.x_rec);
    let file = work.path().join(".env");
    for macos in ["26.1", "15.6"] {
        let envs = [("AI_ENV_SHIM_PLUGIN_VERSION", "v0.2.1"), ("AI_ENV_SHIM_MACOS", macos)];
        let where_to = if macos == "15.6" { " (Homebrew has it for macOS 26 and newer only)" } else { "" };
        let why = format!("age-plugin-se 0.2.1 is too old: with it Touch ID opens no file that age 1.4.0 or newer seals — install 0.3.0 or newer: brew upgrade age-plugin-se{where_to}");
        let sealed = sealed_to(&point);
        fs::write(&file, &sealed).unwrap();
        for args in [&["rekey", "."][..], &["keys", "restore", "testkey", "--rekey", "."]] {
            let out = run_ai_env_stdin_env(&shim, &keystore, work.path(), args, &format!("{}\n", shim.x_identity), &envs);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
            assert!(err.contains(&format!("{why} (nothing was changed)")) && !err.contains("Paste the"), "{args:?}: {err}");
        }
        let (status, shown) = at_a_terminal(&shim, &keystore, work.path(), &["edit"], &envs).finish();
        assert!(status.code() == Some(1) && shown.contains(&format!("{why} (nothing was changed)")), "{shown}");
        assert_eq!(fs::read_to_string(&file).unwrap(), sealed, "as it was");
        assert!(!shim.argv_log().lines().any(|l| l.starts_with("age -d")), "nothing was opened");

        fs::write(&file, "A=1\n").unwrap();
        let out = run_ai_env_env(&shim, &keystore, work.path(), &["encrypt"], &envs);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && err.contains(&format!("warning: {why}. Until then this file opens with its recovery identity only")), "{err}");
        assert_eq!(payload(&file), b"A=1\n");
    }
}

// ---- at a terminal ----------------------------------------------------------

/// `ai-env ARGS` in `work` with the shim's tools, on a terminal of its own.
fn at_a_terminal(shim: &Shim, keystore: &Path, work: &Path, args: &[&str], envs: &[(&str, &str)]) -> Pty {
    let mut cmd = Command::new(bin());
    cmd.current_dir(work)
        .env_clear()
        .env("PATH", shim.path_env())
        .env("HOME", work)
        .env("AI_ENV_DIR", keystore)
        .envs(envs.iter().copied())
        .args(args);
    Pty::start(cmd)
}

/// A pasted recovery identity arrives whole through a terminal: the kernel's
/// line editing takes up to 1024 bytes a line, and the prompt reads one line
/// with the echo off. With a paste that lost a character nobody is locked out:
/// it is refused, and asked for again.
#[test]
fn a_pasted_recovery_identity_arrives_whole_through_a_terminal() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let (identity, _) = at_a_terminal(&shim, &keystore, work.path(), &["keygen", "k1"], &[]).ceremony();
    assert!(identity == shim.pq_identity, "what age-keygen made");
    assert_pair(&keystore, "k1", [&shim.se_pq_rec, &shim.pq_rec]);

    // The same line at the prompt of `keys restore`, on another Mac.
    let keystore = work.path().join("ks2");
    let mut term = at_a_terminal(&shim, &keystore, work.path(), &["keys", "restore", "k2"], &[]);
    term.paste("from Strongbox (attempt 1/3): ", &identity);
    let (status, shown) = term.finish();
    assert!(status.success() && !shown.contains(&identity), "restored, the paste not shown");
    assert_pair(&keystore, "k2", [&shim.se_pq_rec, &shim.pq_rec]);
}

/// The paste prompt takes a line of any length: a post-quantum recipient, the
/// public half pasted by mistake, is refused like any other wrong line, and the
/// prompt comes again. The keys that correct a line work: Ctrl-U takes it back,
/// Backspace its last character, whatever that is, and Ctrl-D ends it.
#[test]
fn a_paste_prompt_takes_any_line_and_its_corrections() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let mut term = at_a_terminal(&shim, &keystore, work.path(), &["keys", "restore", "k1"], &[]);
    assert_eq!(shim.pq_rec.len(), 1959, "more than a terminal's line editing holds");
    term.paste("(attempt 1/3): ", &shim.pq_rec);
    let second = "(attempt 2/3): ";
    term.wait_for(second, |t| t.shown().contains(second) && !t.echoes());
    term.type_text("\x04");
    let (most, last) = shim.pq_identity.split_at(76);
    term.paste("(attempt 3/3): ", &format!("not this one\x15{most}xé\x7f\x7f{last}"));
    let (status, shown) = term.finish();
    assert!(status.success(), "{status}: {}", shown.replace(most, "IDENTITY"));
    assert_eq!(shown.matches("that is not a valid AGE-SECRET-KEY line").count(), 1, "the recipient; an empty line is just asked again");
    assert!(!shown.contains(most) && !shown.contains(&shim.pq_rec[..60]), "nothing typed is shown");
    assert_pair(&keystore, "k1", [&shim.se_pq_rec, &shim.pq_rec]);
}

/// Ctrl-C at the paste-back leaves a key that was never finished. Files of the
/// other keys open as before; the doctor and every command that would use or
/// make that key say what it is and how to remove it, after which the name is
/// free again.
#[test]
fn an_interrupted_ceremony_stops_no_other_key() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let point = fake_keystore(&keystore);
    fs::write(work.path().join(".env"), sealed_to(&point)).unwrap();
    let mut term = at_a_terminal(&shim, &keystore, work.path(), &["keygen", "half"], &[]);
    let first = "confirm you saved it (attempt 1/3): ";
    term.wait_for(first, |t| t.shown().contains(first) && !t.echoes());
    term.type_text("\x03");
    let (status, _) = term.finish();
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(status.signal(), Some(libc::SIGINT), "Ctrl-C ends it: {status}");
    assert!(keystore.join("keys/half/identity.txt").exists() && !keystore.join("keys/half/recipients.txt").exists());

    let run = |args: &[&str]| {
        let out = run_ai_env_stdin(&shim, &keystore, work.path(), args, &format!("{}\n", shim.pq_identity));
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    assert_eq!(run(&["which"]), (Some(0), "testkey\n".to_string(), String::new()), "the others are found");
    assert_eq!(run(&["show"]).0, Some(0));
    let why = "If its making was interrupted, no file needs it: ai-env keys forget half --yes. If its folder was copied here in part, copy the rest";
    fs::write(work.path().join("new.env"), "A=1\n").unwrap();
    for args in [&["keygen", "half"][..], &["keys", "restore", "half"], &["keys", "restore", "half", "--rekey", "."], &["encrypt", "-k", "half", "new.env"]] {
        let (code, _, err) = run(args);
        assert!(code.is_some_and(|c| c != 0) && err.contains(why), "{args:?}: {code:?} {err}");
    }
    #[cfg(not(feature = "bridge"))]
    {
        let rows = doctor_rows(&run_ai_env(&shim, &keystore, work.path(), &["doctor", "--json"]), "key half");
        assert!(rows.len() == 1 && rows[0]["tag"] == "no" && rows[0]["text"].as_str().unwrap().contains(why), "{rows:?}");
    }
    // So does a key whose files tell nothing; whether it opens a file no other key does is said.
    fs::create_dir(keystore.join("keys/odd")).unwrap();
    fs::write(keystore.join("keys/odd/identity.txt"), "damaged\n").unwrap();
    assert_eq!(run(&["which"]).1, "testkey\n");
    fs::write(work.path().join("foreign.env"), sealed_to(&stand_in_point())).unwrap();
    let (code, _, err) = run(&["which", "foreign.env"]);
    assert!(code == Some(4) && err.contains("(key \"odd\" has no ") && err.contains(": whether it opens this file is not known)"), "{err}");

    assert_eq!(run(&["keys", "forget", "half", "--yes"]).0, Some(0));
    let (code, _, err) = run(&["keygen", "half"]);
    assert_eq!(code, Some(0), "{err}");
}

/// Edits `.env` in the form as a person does: `X` typed at the end of the
/// first value, saved (Ctrl-S), closed (Ctrl-Q). Returns what the terminal
/// showed after the form closed.
fn edit_at_a_terminal(shim: &Shim, keystore: &Path, work: &Path, envs: &[(&str, &str)]) -> String {
    let file = work.join(".env");
    let before = fs::read_to_string(&file).unwrap();
    let mut term = at_a_terminal(shim, keystore, work, &["edit"], envs);
    term.wait_for("form", |t| t.shown().contains("\x1b[?2004h"));
    term.type_text("\rX\r\x13");
    term.wait_for("save", |_| fs::read_to_string(&file).unwrap() != before);
    term.type_text("\x11");
    let (status, shown) = term.finish();
    assert!(status.success(), "{status}: {shown:?}");
    let after = shown.rsplit_once("\x1b[?1049l").expect("the form closed").1;
    after.replace("\x1b[?25h", "").trim().to_string() // the cursor, back
}

/// The editor saves a post-quantum key's file and a classic key's: age's
/// warning about the latter, which the form would draw over, is shown once it
/// is closed. A key age seals nothing to is refused before the Touch ID.
#[test]
fn edit_saves_a_file_of_either_kind_of_key() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let point = fake_keystore(&keystore);
    let key = add_pq_key(&keystore, "mine", &pq_recipient());
    let opened = work.path().join("opened");
    fs::write(&opened, "A=1\nB=two\n").unwrap();
    let envs = [("AI_ENV_SHIM_OPENS", opened.to_str().unwrap())];
    let warning = "warning: key \"testkey\" is classic: a future quantum computer could open the files sealed to it — ai-env keys rotate testkey --rekey DIR replaces it";
    for (name, sealed, note) in [("mine", pq_sealed_to(&key, 32), ""), ("testkey", sealed_to(&point), warning)] {
        fs::write(work.path().join(".env"), sealed).unwrap();
        assert_eq!(edit_at_a_terminal(&shim, &keystore, work.path(), &envs), note, "{name}");
        assert_eq!(payload(&work.path().join(".env")), b"A=1X\nB=two\n", "{name}");
        let sealed_with = format!("age -e -R {}", keystore.join("keys").join(name).join("recipients.txt").display());
        assert_eq!(shim.argv_log().lines().last(), Some(sealed_with.as_str()), "{name}");
    }

    let path = keystore.join("keys/mine/recipients.txt");
    let whole = fs::read_to_string(&path).unwrap();
    let stray = format!("{whole}{}\n", x25519_recipient());
    let lost: String = whole.lines().take(1).map(|l| format!("{l}\n")).collect();
    fs::write(work.path().join(".env"), pq_sealed_to(&key, 32)).unwrap();
    let opens = |shim: &Shim| shim.argv_log().lines().filter(|l| l.starts_with("age -d")).count();
    let before = opens(&shim);
    for (recipients, why) in [(stray, "this key is post-quantum, but "), (lost, "does not list the recipient of key \"mine\"'s own recovery identity")] {
        fs::write(&path, recipients).unwrap();
        let (status, shown) = at_a_terminal(&shim, &keystore, work.path(), &["edit"], &envs).finish();
        assert_eq!(status.code(), Some(1), "{shown}");
        assert!(shown.contains(why) && !shown.contains("\x1b[?1049h"), "{shown:?}");
        assert_eq!(opens(&shim), before, "no Touch ID");
    }
}

// ---- with the real age ------------------------------------------------------

/// Puts the software `identity` where key `name` has its enclave identity, so
/// that the real age opens its files without the enclave (which no test here
/// uses: tests/hardware.rs does).
fn open_without_the_enclave(keystore: &Path, name: &str, identity: &str) {
    let path = keystore.join("keys").join(name).join("identity.txt");
    let text = fs::read_to_string(&path).unwrap();
    let lines = text.lines().map(|l| if l.starts_with("AGE-PLUGIN-SE-1") { identity } else { l });
    fs::write(&path, lines.collect::<Vec<_>>().join("\n") + "\n").unwrap();
}

/// A post-quantum key from its ceremony on, with the real age and age-keygen:
/// age seals to both of its recipients, ai-env finds the key by age's own
/// tag, and what `encrypt`, `rekey` and the editor wrote opens again. A file at the
/// limit makes the longest line docker reads; a byte more is refused.
#[test]
fn a_post_quantum_key_works_with_the_real_age() {
    let Some(shim) = Shim::real("a_post_quantum_key_works_with_the_real_age") else { return };
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let run = |args: &[&str]| {
        let out = run_ai_env(&shim, &keystore, work.path(), args);
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let (identity, _) = at_a_terminal(&shim, &keystore, work.path(), &["keygen", "k1"], &[]).ceremony();
    open_without_the_enclave(&keystore, "k1", &identity);

    let file = work.path().join(".env");
    let limit = 45_870;
    let plain = format!("A=1\nB={}\n", "x".repeat(limit - 7));
    fs::write(&file, format!("{plain}\n")).unwrap();
    let (code, _, err) = run(&["encrypt"]);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains(&format!("is {} bytes; a file sealed to key \"k1\" holds at most {limit} ", limit + 1)), "{err}");
    fs::write(&file, &plain).unwrap();
    let (code, _, err) = run(&["encrypt"]);
    assert!(code == Some(0) && !err.contains("quantum"), "{err}");
    let sealed = fs::read_to_string(&file).unwrap();
    let line = sealed.lines().find(|l| l.starts_with("AI_ENV_DATA=")).unwrap().len() + 1;
    let docker = ai_env_cli::container::LINE_LIMIT;
    assert!(line <= docker && line + 4 > docker, "the longest line of whole base64 groups: {line}");

    let (_, said, _) = run(&["info", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&said).unwrap();
    let kinds: Vec<_> = v["stanzas"].as_array().unwrap().iter().map(|s| (s["type"].as_str().unwrap(), s["matches_key"] == true)).collect();
    assert_eq!((v["key"].as_str(), kinds), (Some("k1"), vec![("mlkem768p256tagv2", true), ("mlkem768x25519", false)]), "{v}");
    let opens = |want: &str| {
        let (code, said, err) = run(&["show"]);
        assert!(code == Some(0) && said == want, "{err}");
    };
    opens(&plain);
    let (code, _, err) = run(&["rekey", "."]);
    assert!(code == Some(0) && !err.contains("quantum"), "{err}");
    assert_ne!(fs::read_to_string(&file).unwrap(), sealed, "sealed again");
    opens(&plain);

    fs::write(&file, "A=1\nB=two\n").unwrap();
    assert_eq!(run(&["encrypt"]).0, Some(0));
    assert_eq!(edit_at_a_terminal(&shim, &keystore, work.path(), &[]), "", "nothing to say of a post-quantum key's file");
    opens("A=1X\nB=two\n");
    assert!(!shim.argv_log().contains("AGE-SECRET-KEY"), "no secrets in argv");
}

/// A classic key keeps working with the real age, which warns about each file
/// it seals or opens for one: ai-env says it once per command that seals. Its
/// recovery identity makes a classic pair again, or moves its files to a
/// post-quantum one (`--new-recovery --rekey`), which then opens them alone.
#[test]
fn a_classic_key_works_and_moves_to_a_post_quantum_one_with_the_real_age() {
    let Some(shim) = Shim::real("a_classic_key_works_and_moves_to_a_post_quantum_one_with_the_real_age") else { return };
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let restore = ["keys", "restore", "old"];
    let out = run_ai_env_stdin(&shim, &keystore, work.path(), &restore, &format!("{}\n", shim.x_identity));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_pair(&keystore, "old", [&shim.se_rec, &shim.x_rec]);
    open_without_the_enclave(&keystore, "old", &shim.x_identity);

    // An environment that asks age for post-quantum recipients alone is not ai-env's to break a key with.
    let run = |args: &[&str]| {
        let out = run_ai_env_env(&shim, &keystore, work.path(), args, &[("AGE_PQC_REQUIRED", "YES")]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {err}");
        (String::from_utf8_lossy(&out.stdout).into_owned(), err)
    };
    for name in ["a.env", "b.env"] {
        fs::write(work.path().join(name), format!("NAME={name}\n")).unwrap();
        let (_, err) = run(&["encrypt", name]);
        assert_eq!((err.matches("ai-env keys rotate old").count(), err.matches("quantum").count()), (1, 1), "{err}");
    }
    let (_, err) = run(&["rekey", "."]);
    assert_eq!((err.matches("re-encrypted").count(), err.matches("quantum").count()), (2, 1), "{err}");
    let (said, err) = run(&["show", "b.env"]);
    assert_eq!((said.as_str(), err.as_str()), ("NAME=b.env\n", ""));

    // The move, as on a new Mac: the OLD identity opens the files, the new pair
    // seals them. While the classic key is here its files are its own.
    let args = ["keys", "restore", "new", "--new-recovery", "--rekey", "."];
    run(&["keys", "forget", "old", "--yes"]);
    let mut term = at_a_terminal(&shim, &keystore, work.path(), &args, &[]);
    term.paste("from Strongbox (attempt 1/3): ", &shim.x_identity);
    say_yes(&mut term, 2);
    let (identity, shown) = term.ceremony();
    assert!(shown.contains("re-encrypted 2 file(s) to key \"new\" (0 skipped, 0 failed)") && !shown.contains("future quantum"), "both moved");
    open_without_the_enclave(&keystore, "new", &identity);
    for name in ["a.env", "b.env"] {
        assert_eq!(run(&["which", name]).0, "new\n");
        assert_eq!(run(&["show", name]).0, format!("NAME={name}\n"));
    }
    let saved = work.path().join("identity");
    fs::write(&saved, format!("{}\n", shim.x_identity)).unwrap();
    let out = run_ai_env(&shim, &keystore, work.path(), &["decrypt", "a.env", "-o", "-", "-i", saved.to_str().unwrap()]);
    assert!(!out.status.success(), "the old identity opens nothing that moved");
}

/// Answers the question about `files` files.
fn say_yes(term: &mut Pty, files: usize) {
    let question = format!("Re-encrypt these {files} file(s)? Type yes: ");
    term.wait_for(&question, |t| t.shown().contains(&question) && t.echoes());
    term.type_text("yes\r");
}

/// A keystore and its files with the real age, for what a `--new-recovery`
/// leaves behind.
struct Left {
    shim: Shim,
    work: tempfile::TempDir,
}

impl Left {
    /// With `old`, a classic key made from `shim.x_identity`.
    fn new(test: &str) -> Option<Self> {
        let left = Self { shim: Shim::real(test)?, work: tempfile::tempdir().unwrap() };
        assert_eq!(left.run(&["keys", "restore", "old"], &[&left.shim.x_identity]).0, Some(0));
        Some(left)
    }

    fn keystore(&self) -> PathBuf {
        self.work.path().join("ks")
    }

    /// `ai-env ARGS`, a line of `lines` for each prompt: exit code, stdout, stderr.
    fn run(&self, args: &[&str], lines: &[&str]) -> (Option<i32>, String, String) {
        let input: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let out = run_ai_env_stdin(&self.shim, &self.keystore(), self.work.path(), args, &input);
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    }

    fn seal(&self, name: &str, key: &str) {
        fs::write(self.work.path().join(name), format!("NAME={name}\n")).unwrap();
        let (code, _, err) = self.run(&["encrypt", "-k", key, name], &[]);
        assert_eq!(code, Some(0), "{name}: {err}");
    }

    /// Does the file open with `identity` alone, by age itself?
    fn opens(&self, name: &str, identity: &str) -> bool {
        let path = self.work.path().join("identity");
        fs::write(&path, format!("{identity}\n")).unwrap();
        let (code, said, _) = self.run(&["decrypt", name, "-o", "-", "-i", path.to_str().unwrap()], &[]);
        code == Some(0) && said == format!("NAME={name}\n")
    }
}

/// What a `--new-recovery` sweep leaves behind opens again with the OLD
/// identity, by the command its messages give, and nothing on the way says that
/// identity is wrong: here one file could not be written.
#[test]
fn files_a_new_recovery_left_behind_open_again_with_the_old_identity() {
    let test = "files_a_new_recovery_left_behind_open_again_with_the_old_identity";
    let Some(left) = Left::new(test) else { return };
    let old = &left.shim.x_identity;
    for name in ["a.env", "b.env"] {
        left.seal(name, "old");
    }
    assert_eq!(left.run(&["keys", "forget", "old", "--yes"], &[]).0, Some(0));
    // One file in the way of its own replacement: the temp file a killed sweep leaves.
    let in_the_way = left.work.path().join(".b.env.tmp");
    fs::write(&in_the_way, "").unwrap();
    // Each new pair has an enclave key of its own: a shim's plugin makes one.
    let second = Shim::real(test).unwrap();
    let mut term = at_a_terminal(&second, &left.keystore(), left.work.path(), &["keys", "restore", "new", "--new-recovery", "--rekey", "."], &[]);
    term.paste("from Strongbox (attempt 1/3): ", old);
    say_yes(&mut term, 2);
    let new = term.paste_back();
    let (status, shown) = term.finish();
    assert_eq!(status.code(), Some(1), "{}", shown.replace(&new, "IDENTITY"));
    let again = "1 file(s) could not be re-encrypted — fix the cause above and re-run: ai-env keys restore new --rekey ., and paste the same OLD identity again";
    assert!(shown.contains(again), "{}", shown.replace(&new, "IDENTITY"));
    assert!(left.opens("a.env", &new) && !left.opens("a.env", old) && left.opens("b.env", old), "one moved, one left");
    fs::remove_file(&in_the_way).unwrap();
    let sweep = |identity: &str| left.run(&["keys", "restore", "new", "--rekey", "."], &[identity]);
    // The new pair's own identity opens none of what is left, and the sweep says so.
    let (code, said, _) = sweep(&new);
    assert!(code == Some(0) && said.contains("(1 skipped, 0 failed)") && !left.opens("b.env", &new), "{said}");
    let (code, said, err) = sweep(old);
    assert_eq!(code, Some(0), "{err}");
    assert!(said.contains("this is the OLD recovery identity of key \"new\"") && !err.contains("Type yes"), "known, so not asked about: {said}{err}");
    assert!(said.contains("re-encrypted 1 file(s) to key \"new\" (1 skipped, 0 failed)") && !err.contains("WRONG"), "{said}{err}");
    assert!(left.opens("a.env", &new) && left.opens("b.env", &new) && !left.opens("b.env", old), "both moved");

    // Nothing is left for either: neither is called wrong, and the old one is still to be kept.
    for name in ["a.env", "b.env"] {
        fs::remove_file(left.work.path().join(name)).unwrap();
    }
    fs::write(left.work.path().join("foreign.env"), sealed_to(&stand_in_point())).unwrap();
    for (identity, line) in [(old, "needs this OLD recovery identity. KEEP it all the same"), (&new, "was for this identity: each is another key's, or was sealed to an EARLIER")] {
        let (code, said, err) = sweep(identity);
        assert_eq!(code, Some(0), "{err}");
        assert!(said.contains(line) && !said.contains("WARNING") && !said.contains("DIFFERENT"), "{said}");
    }
}

/// The same after a restore without a sweep, which has no old identity to
/// remember: the files it opens are listed, and a `yes` moves them, but none
/// that was sealed to the new pair since.
#[test]
fn files_from_before_a_restore_without_a_sweep_open_again() {
    let test = "files_from_before_a_restore_without_a_sweep_open_again";
    let Some(left) = Left::new(test) else { return };
    let old = &left.shim.x_identity;
    left.seal("c.env", "old");
    assert_eq!(left.run(&["keys", "forget", "old", "--yes"], &[]).0, Some(0));
    let second = Shim::real(test).unwrap();
    let (two, shown) = at_a_terminal(&second, &left.keystore(), left.work.path(), &["keys", "restore", "old", "--new-recovery"], &[]).ceremony();
    assert!(shown.contains("run ai-env keys restore old --rekey DIR and paste the OLD identity"), "{}", shown.replace(&two, "IDENTITY"));
    left.seal("since.env", "old");
    let (code, _, err) = left.run(&["show", "c.env"], &[]);
    assert!(code == Some(4) && err.contains("for a file from before a --new-recovery or a rotation of the key that is the OLD one") && err.contains("ai-env keys restore NAME --rekey ."), "{err}");

    // The question is shown as it is answered; the paste before it is not.
    let mut term = at_a_terminal(&left.shim, &left.keystore(), left.work.path(), &["keys", "restore", "old", "--rekey", "."], &[]);
    term.paste("from Strongbox (attempt 1/3): ", old);
    say_yes(&mut term, 1);
    let (status, shown) = term.finish();
    assert!(status.success() && !shown.contains(old), "{status}");
    assert!(shown.contains("It opens:\r\n  ./c.env\r\nRe-encrypted") && shown.contains("Type yes: yes\r\n"), "{shown}");
    assert!(shown.contains("re-encrypted 1 file(s) to key \"old\" (1 skipped, 0 failed)"), "{shown}");
    assert!(left.opens("c.env", &two) && !left.opens("c.env", old) && left.opens("since.env", &two), "nothing is lost");
}

/// A key is made from a recovery identity that another key here has, or had, only
/// after a `yes`: two keys can share one, and it may be the wrong entry. What the
/// other key opens stays its own either way.
#[test]
fn another_keys_recovery_identity_is_asked_about() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let theirs = add_pq_key(&keystore, "work", &shim.pq_rec);
    let meta = keystore.join("keys/work/meta.toml");
    fs::write(&meta, format!("{}replaced_recovery = \"{}\"\n", fs::read_to_string(&meta).unwrap(), shim.x_rec)).unwrap();
    let file = work.path().join("w.env");
    fs::write(&file, pq_sealed_to(&theirs, 32)).unwrap();
    let before = fs::read_to_string(&file).unwrap();
    let run = |args: &[&str], lines: &str| {
        let out = run_ai_env_stdin(&shim, &keystore, work.path(), args, lines);
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let shop = keystore.join("keys/shop");
    let sweep = ["keys", "restore", "shop", "--rekey", "."];
    for (identity, told) in [(&shim.pq_identity, "Key \"work\" here has this recovery identity.\n"), (&shim.x_identity, "Key \"work\" here had this recovery identity before the one it has now.\n")] {
        for args in [&sweep[..], &sweep[..3]] {
            for answer in ["", "no", "y"] {
                let (code, _, err) = run(args, &format!("{identity}\n{answer}\n"));
                assert!(code == Some(1) && err.contains(told) && err.contains("nothing was created"), "{args:?} {answer:?}: {err}");
                assert!(err.contains("ai-env keys restore work --rekey DIR") && err.contains("by mistake, answer no, then ai-env keys forget work --yes") == told.contains("here has") && err.contains("Make key \"shop\" from it? Type yes: "), "{err}");
                assert!(!err.contains("WRONG") && !shop.exists() && fs::read_to_string(&file).unwrap() == before, "{args:?} {answer:?}");
            }
        }
    }
    assert!(!shim.argv_log().contains("keygen --access-control"), "no enclave key was made: {}", shim.argv_log());

    for identity in [&shim.pq_identity, &shim.x_identity] {
        let (code, said, err) = run(&sweep, &format!("{identity}\nyes\n"));
        assert!(code == Some(0) && said.contains("re-encrypted 0 file(s) to key \"shop\" (1 skipped, 0 failed)"), "{said}{err}");
        assert!(err.contains("skipping ./w.env — belongs to key \"work\", not \"shop\""), "{err}");
        // The key is here now, with that identity: nothing to ask about.
        let (code, _, err) = run(&sweep, &format!("{identity}\n"));
        assert!(code == Some(0) && !err.contains("Type yes"), "{err}");
        fs::remove_dir_all(&shop).unwrap();
    }
    // As the OLD one of a `--new-recovery` it opens nothing that could move, and
    // is not remembered as this key's.
    let (code, said, err) = run(&["keys", "restore", "shop", "--new-recovery", "--rekey", "."], &format!("{}\n{}\n", shim.x_identity, shim.pq_identity));
    assert!(code == Some(0) && !err.contains("Type yes") && said.contains("opened NONE of the 1 container(s)"), "{said}{err}");
    assert!(!fs::read_to_string(shop.join("meta.toml")).unwrap().contains("replaced_recovery"));
    let (code, _, err) = run(&sweep, &format!("{}\nyes\n", shim.x_identity));
    assert!(code == Some(1) && err.contains("Key \"work\" here had this recovery identity before the one it has now. It opens no file under . that needs it — nothing was changed. Paste the identity of \"shop\", or for the files of \"work\": ai-env keys restore work --rekey DIR"), "{err}");
    assert_eq!(fs::read_to_string(&file).unwrap(), before);
}

/// Two keys made from one recovery identity, as an older ai-env allowed, both
/// come back after both are gone, each with its files.
#[test]
fn two_keys_of_one_recovery_identity_both_come_back() {
    let test = "two_keys_of_one_recovery_identity_both_come_back";
    let Some(mut left) = Left::new(test) else { return };
    let shared = left.shim.x_identity.clone();
    let restore = |left: &mut Left, args: &[&str], lines: &[&str]| {
        // Each has an enclave key of its own: a shim's plugin makes one.
        let mut other = Shim::real(test).unwrap();
        std::mem::swap(&mut left.shim, &mut other);
        let (code, said, err) = left.run(&[&["keys", "restore"], args].concat(), lines);
        assert_eq!(code, Some(0), "{args:?}: {said}{err}");
        err
    };
    restore(&mut left, &["twin"], &[&shared, "yes"]);
    for (name, key) in [("one/a.env", "old"), ("two/b.env", "twin")] {
        fs::create_dir(left.work.path().join(&name[..3])).unwrap();
        left.seal(name, key);
    }
    for key in ["old", "twin"] {
        assert_eq!(left.run(&["keys", "forget", key, "--yes"], &[]).0, Some(0));
    }
    let err = restore(&mut left, &["twin", "--rekey", "two"], &[&shared]);
    assert!(!err.contains("Type yes"), "no key here has it: {err}");
    restore(&mut left, &["old", "--rekey", "one"], &[&shared, "yes"]);
    for (name, key) in [("one/a.env", "old\n"), ("two/b.env", "twin\n")] {
        assert_eq!(left.run(&["which", name], &[]).1, key, "{name}");
        assert!(left.opens(name, &shared), "{name}");
    }
}

/// `--new-recovery --rekey` with an identity ai-env does not know as the key's,
/// here that of a key which is not on this Mac: the files are named before
/// anything is made, and only a `yes` takes them and remembers the identity.
#[test]
fn a_new_recovery_names_the_files_before_it_takes_them() {
    let Some(left) = Left::new("a_new_recovery_names_the_files_before_it_takes_them") else { return };
    let theirs = &left.shim.x_identity;
    left.seal("w.env", "old");
    assert_eq!(left.run(&["keys", "forget", "old", "--yes"], &[]).0, Some(0));
    let args = ["keys", "restore", "shop", "--new-recovery", "--rekey", "."];
    for answer in ["no", ""] {
        let (code, _, err) = left.run(&args, &[theirs, answer]);
        assert!(code == Some(1) && err.contains("It opens:\n  ./w.env\nRe-encrypted, they open with key \"shop\" (Touch ID, or the recovery identity it gets now)"), "{err}");
        assert!(err.contains("answer no and make that key: ai-env keys restore OTHER --rekey DIR") && err.contains("nothing was created"), "{err}");
        assert!(!left.keystore().join("keys/shop").exists() && left.opens("w.env", theirs), "{answer:?}");
    }

    // With nothing to take there is nothing to confirm, and later it is asked about.
    fs::create_dir(left.work.path().join("empty")).unwrap();
    let mut term = at_a_terminal(&left.shim, &left.keystore(), left.work.path(), &["keys", "restore", "shop", "--new-recovery", "--rekey", "empty"], &[]);
    term.paste("from Strongbox (attempt 1/3): ", theirs);
    let (_, shown) = term.ceremony();
    assert!(!shown.contains("Type yes"));
    let sweep = |answer: &str| left.run(&["keys", "restore", "shop", "--rekey", "."], &[theirs, answer]);
    let (code, _, err) = sweep("no");
    assert!(code == Some(1) && err.contains("It opens:\n  ./w.env\n") && err.contains("nothing was changed") && left.opens("w.env", theirs), "{err}");

    // The key it is of comes back, and the files are its own again.
    let (code, said, err) = left.run(&["keys", "forget", "shop", "--yes"], &[]);
    assert!(code == Some(0), "{said}{err}");
    let (code, _, err) = left.run(&["keys", "restore", "old", "--rekey", "."], &[theirs]);
    assert!(code == Some(0) && !err.contains("Type yes") && left.run(&["which", "w.env"], &[]).1 == "old\n", "{err}");
}

/// A post-quantum identity sweeps nothing into a classic key: the files would
/// lose that protection, and the identity that protects them.
#[test]
fn a_post_quantum_identity_moves_no_file_to_a_classic_key() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let point = fake_keystore(&keystore);
    give_recovery(&keystore, &point, &x25519_recipient());
    let file = work.path().join(".env");
    fs::write(&file, pq_sealed_to(&stand_in_hybrid().0, 32)).unwrap();
    let before = fs::read_to_string(&file).unwrap();
    let out = run_ai_env_stdin(&shim, &keystore, work.path(), &["keys", "restore", "testkey", "--rekey", "."], &format!("{}\nyes\n", shim.pq_identity));
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("that identity is post-quantum, and key \"testkey\" is classic") && err.contains("ai-env keys forget testkey --yes, then ai-env keys restore testkey --rekey DIR"), "{err}");
    assert_eq!(fs::read_to_string(&file).unwrap(), before);
}

/// `keys forget` says what will open the key's files: its recovery identity,
/// nothing at all, or that its meta.toml does not tell.
#[test]
fn forgetting_a_key_tells_what_opens_its_files() {
    let shim = Shim::new();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    for (case, asked, done) in [
        ("recovery", "openable ONLY via their recovery identity", "recovery identity in Strongbox still opens its files; make them open with Touch ID again later with: ai-env keys restore testkey --rekey DIR)"),
        ("none", "it has NO recovery identity: NOTHING will open the files encrypted to it", "it had no recovery identity: nothing opens its files now"),
        ("unknown", "its meta.toml does not tell whether it has a recovery identity: without one NOTHING will open the files encrypted to it", "its files open only with its recovery identity, if it had one: ai-env keys restore testkey --rekey DIR)"),
    ] {
        let point = fake_keystore(&keystore);
        match case {
            "recovery" => give_recovery(&keystore, &point, &x25519_recipient()),
            "unknown" => fs::write(keystore.join("keys/testkey/meta.toml"), "damaged").unwrap(),
            _ => {}
        }
        let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "forget", "testkey"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.code() == Some(1) && err.contains(asked) && err.contains("Re-run with --yes"), "{case}: {err}");
        assert!(case == "recovery" || !err.contains("ONLY via"), "{case}: {err}");
        let out = run_ai_env(&shim, &keystore, work.path(), &["keys", "forget", "testkey", "--yes"]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains(done), "{case}: {said}");
        assert!(case == "recovery" || !said.contains("still opens"), "{case}: {said}");
        assert!(!keystore.join("keys/testkey").exists());
    }
}

/// Both ways ai-env has a file sealed (`encrypt`'s, and the editor's streaming
/// one) refuse a classic line in a post-quantum key's recipients.txt with the
/// real age: beside the pair, where age refuses, and alone, where age by itself
/// would seal and only warn, so it is not asked.
#[test]
fn a_stray_classic_line_seals_nothing_with_the_real_age() {
    let Some(shim) = Shim::real("a_stray_classic_line_seals_nothing_with_the_real_age") else { return };
    let age = ai_env_cli::age_cmd::AgeTool::probe().unwrap();
    let work = tempfile::tempdir().unwrap();
    let keystore = work.path().join("ks");
    let key_dir = keystore.join("keys/mine");
    fs::create_dir_all(&key_dir).unwrap();
    let public = format!("# public key: {}\n# public key (post-quantum): {}\n", shim.se_rec, shim.se_pq_rec);
    fs::write(key_dir.join("identity.txt"), format!("{public}{}\n", shim.pq_identity)).unwrap();
    let recipients = key_dir.join("recipients.txt");
    let plain = b"SECRET=x\n";
    let seal = |lines: &str| {
        fs::write(&recipients, lines).unwrap();
        let streamed = age.encrypt_streaming(&recipients, |to| Ok(to.write_all(plain)?));
        [age.encrypt(&recipients, plain).err(), streamed.err()].map(|e| e.map(|e| e.to_string()))
    };
    let pair = format!("{}\n{}\n", shim.se_pq_rec, shim.pq_rec);
    assert_eq!(seal(&pair), [None, None], "the pair alone is sealed to");
    for lines in [format!("{pair}{}\n", shim.x_rec), format!("{}\n", shim.x_rec)] {
        for said in seal(&lines) {
            let said = said.expect("refused");
            assert!(said.contains("this key is post-quantum, but ") && said.contains(&shim.x_rec), "{said}");
            assert_eq!(said.contains("age: error: refusing to encrypt to recipients that are not post-quantum"), lines.contains(&pair), "{said}");
        }
        let file = work.path().join(".env");
        fs::write(&file, plain).unwrap();
        let args = ["encrypt", "-k", "mine"];
        let out = run_ai_env_env(&shim, &keystore, work.path(), &args, &[("AGE_PQC_REQUIRED", "ALLOW_INSECURE")]);
        assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(fs::read(&file).unwrap(), plain, "the file as it was");
    }
    // recipients.txt holds the classic line alone now, and age by itself seals to it.
    let sealed = Command::new(age.age_path()).args(["-e", "-R"]).arg(&recipients).arg(work.path().join(".env")).output().unwrap();
    assert!(sealed.status.success() && !sealed.stdout.is_empty(), "{}", String::from_utf8_lossy(&sealed.stderr));
}
