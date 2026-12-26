//! `ai-env keys rotate`, `rekey --to` and the `keys forget` that waits for
//! them, through the real `ai-env` and the installed age: every file here is
//! sealed and opened for real. Only the enclave is a stand-in: a fake
//! age-plugin-se makes keys whose private half nobody has, and where age would
//! ask the enclave (`-i keys/NAME/identity.txt`), a wrapper notes a `touch-id`
//! and opens the file with the recovery identity of that same key. What the
//! real enclave does is in tests/hardware.rs.
//!
//! Every key, identity and file is made when a test runs: none is committed.
#[path = "common/age_material.rs"]
mod age_material;
#[path = "common/pty.rs"]
mod pty;

use age_material::{
    hybrid_identity, hybrid_key, hybrid_recipient, keystore_identity, tag_recipient, x25519_recipient,
};
use pty::Pty;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// In front of the real age. `RIG_DO` is what goes wrong at the `RIG_NTH` call
/// (or at `all`) whose log line holds `RIG_AT`: `stop` ends ai-env as a power cut
/// would, `fail` and `cancel` end this age, `tamper` seals other bytes, `half`
/// seals to the last recipient alone (the recovery key), `edit` changes
/// `RIG_FILE` meanwhile and `copy` puts one beside it.
const AGE: &str = r#"#!/bin/sh
line="age $*"
enclave=
case "$1 $2 $3" in
  "-d -i /dev/fd/"*) ;;
  "-d -i "*) grep -q '^AGE-PLUGIN-SE-1' "$3" && enclave=$3 && line="touch-id $3";;
esac
echo "$line" >> '@DIR@/log'
case "$line" in *"${RIG_AT:-nothing}"*)
  n=$(($(cat '@DIR@/count' 2>/dev/null || echo 0) + 1))
  echo $n > '@DIR@/count'
  if [ "$RIG_NTH" = all ] || [ "$RIG_NTH" = $n ]; then
    case "$RIG_DO" in
      stop) kill -9 $PPID; exit 1;;
      fail) cat > /dev/null; echo 'age: error: the rig fails here' >&2; exit 1;;
      cancel) cat > /dev/null; echo 'age: error: age-plugin-se: user canceled' >&2; exit 1;;
      tamper) cat > /dev/null; echo 'OTHER=bytes' | '@AGE@' "$@"; exit;;
      half) '@AGE@' -e -r "$(tail -n 1 "$3")"; exit;;
      edit) echo '# edited' >> "$RIG_FILE";;
      copy) cp "$RIG_FILE" "$(dirname "$RIG_FILE")/copy.env";;
    esac
  fi;;
esac
[ -z "$enclave" ] && exec '@AGE@' "$@"
exec 3<&0
while read -r recipient; do
  id="@DIR@/ids/$(printf %s "$recipient" | tail -c 40)"
  [ -f "$id" ] && exec '@AGE@' -d -i "$id" <&3
done < "$(dirname "$enclave")/recipients.txt"
echo 'age: error: the rig has no such enclave key' >&2; exit 1
"#;

/// In front of the real age-keygen: a new recovery identity is the one in
/// `pq`, which a test then pastes, or without that file a fresh one.
const AGE_KEYGEN: &str = r#"#!/bin/sh
echo "age-keygen $*" >> '@DIR@/log'
[ "$1" = -pq ] || exec '@AGE_KEYGEN@' "$@"
[ -f '@DIR@/pq' ] && exec cat '@DIR@/pq'
made=$('@AGE_KEYGEN@' -pq)
recipient=$(echo "$made" | sed -n 's/^# public key: //p')
echo "$made" | grep '^AGE-SECRET-KEY-' > "@DIR@/ids/$(printf %s "$recipient" | tail -c 40)"
echo "$made"
"#;

/// The fake age-plugin-se: the throwaway key for `--access-control=none`, else
/// the next of the enclave keys made for this rig.
const PLUGIN: &str = r##"#!/bin/sh
echo "age-plugin-se $*" >> '@DIR@/log'
case "$*" in
  --version) echo "${RIG_PLUGIN_VERSION:-v0.3.0}"; exit 0;;
  'keygen --help') echo '  --pq  Generate a post-quantum key'; exit 0;;
  'keygen '*--pq*) ;;
  *) echo 'age-plugin-se: error: the rig makes post-quantum keys only'; exit 255;;
esac
for a in "$@"; do out=$a; done
case "$*" in
  *--access-control=none*)
    [ "$RIG_TRIAL" = fails ] && { echo 'age-plugin-se: error: the rig fails here'; exit 255; }
    cp '@DIR@/enclave/trial' "$out";;
  *) mv "$(ls -d '@DIR@'/enclave/key* | head -n 1)" "$out";;
esac
sed -n 's/^# public key (post-quantum): /Public key: /p' "$out"
"##;

struct Rig {
    tools: tempfile::TempDir,
    /// HOME, with the keystore in `ks` and the files to rotate in `proj`.
    home: tempfile::TempDir,
    /// The recovery identity of `main`, the classic key.
    old: String,
    /// The one its new pair gets, and that identity's recipient.
    new: String,
    new_recipient: String,
}

struct Out {
    code: Option<i32>,
    out: String,
    err: String,
}

/// The plaintext [`Rig::seal`] gives the file `name`.
fn plain(name: &str) -> String {
    format!("NAME={name}\nVALUE=\"two words\"\n")
}

impl Rig {
    /// `None`, after a line on stderr, without a real age, which
    /// AI_ENV_AGE_REQUIRED=1 makes a failure.
    fn new(test: &str) -> Option<Self> {
        use ai_env_cli::age_cmd::{effective_path, find_in_path, AgeTool};
        use std::io::Write as _;
        if let Err(why) = AgeTool::probe() {
            assert_ne!(std::env::var("AI_ENV_AGE_REQUIRED").as_deref(), Ok("1"), "{test} needs a real age: {why}");
            let _ = writeln!(std::io::stderr(), "{test}: skipped, no real age: {why}");
            return None;
        }
        let real = |name: &str| find_in_path(name, &effective_path()).expect("found by the probe").display().to_string();
        let tools = tempfile::tempdir().unwrap();
        let dir = tools.path().canonicalize().unwrap();
        for sub in ["ids", "enclave"] {
            fs::create_dir(dir.join(sub)).unwrap();
        }
        for (name, script) in [
            ("age", AGE),
            ("age-keygen", AGE_KEYGEN),
            ("age-plugin-se", PLUGIN),
            ("sw_vers", "#!/bin/sh\necho \"${RIG_MACOS:-26.1}\"\n"),
        ] {
            let script = script
                .replace("@DIR@", &dir.display().to_string())
                .replace("@AGE@", &real("age"))
                .replace("@AGE_KEYGEN@", &real("age-keygen"));
            fs::write(dir.join(name), script).unwrap();
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut rig = Self {
            home: tempfile::tempdir().unwrap(),
            old: String::new(),
            new: String::new(),
            new_recipient: String::new(),
            tools,
        };
        for name in ["trial", "key1", "key2"] {
            fs::write(dir.join("enclave").join(name), hybrid_identity_of(&rig.enclave_key())).unwrap();
        }
        let (old, recovery) = rig.identity("-pq=false");
        let tag = tag_recipient(&rig.enclave_key().1);
        rig.key("main", &keystore_identity(&tag), &[&tag, &recovery]);
        let work = rig.enclave_key();
        rig.key("work", &hybrid_identity_of(&work), &[&hybrid_recipient(&work.0), &rig.identity("-pq").1]);
        fs::write(rig.ks().join("default"), "main").unwrap();
        (rig.new, rig.new_recipient) = rig.identity("-pq");
        rig.old = old;
        fs::write(dir.join("pq"), format!("# public key: {}\n{}\n", rig.new_recipient, rig.new)).unwrap();
        fs::create_dir(rig.proj()).unwrap();
        Some(rig)
    }

    fn ks(&self) -> PathBuf {
        self.home.path().canonicalize().unwrap().join("ks")
    }

    fn key_dir(&self, name: &str) -> PathBuf {
        self.ks().join("keys").join(name)
    }

    fn proj(&self) -> PathBuf {
        self.home.path().canonicalize().unwrap().join("proj")
    }

    /// An identity of age-keygen's (`-pq` or `-pq=false`) and its recipient; the
    /// rig's enclave opens with it what is sealed to a key with that recipient.
    fn identity(&self, kind: &str) -> (String, String) {
        let out = Command::new(ai_env_cli::age_cmd::find_in_path("age-keygen", &ai_env_cli::age_cmd::effective_path()).unwrap()).arg(kind).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let identity = text.lines().find(|l| l.starts_with("AGE-SECRET-KEY-")).expect("an identity");
        let recipient = text.lines().find_map(|l| l.strip_prefix("# public key: ")).expect("its recipient");
        fs::write(self.tools.path().join("ids").join(&recipient[recipient.len() - 40..]), format!("{identity}\n")).unwrap();
        (identity.to_string(), recipient.to_string())
    }

    /// The public halves of an enclave key, of the curves age checks: an
    /// ML-KEM-768 key of age-keygen's, and openssl's P-256 point.
    fn enclave_key(&self) -> (Vec<u8>, [u8; 33]) {
        let Ok(ai_env_age::Recipient::Pq(ml_kem)) = ai_env_age::decode_recipient(&self.identity("-pq").1) else {
            panic!("age-keygen -pq makes an age1pq1… recipient");
        };
        let ec = "openssl ecparam -name prime256v1 -genkey -noout | openssl ec -pubout -outform DER 2>/dev/null";
        let der = Command::new("/bin/sh").args(["-c", ec]).output().unwrap().stdout;
        assert_eq!(der.len(), 91, "openssl's P-256 public key");
        hybrid_key(&ml_kem[..1184], &der[der.len() - 65..])
    }

    /// A keystore key as `ai-env keygen` leaves it.
    fn key(&self, name: &str, identity: &str, [enclave, recovery]: &[&str; 2]) {
        let (dir, entry) = (self.key_dir(name), format!("ai-env: {name} recovery"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("identity.txt"), identity).unwrap();
        let text = format!("# ai-env key {name}\n# Secure Enclave (daily, Touch ID):\n{enclave}\n# recovery (Strongbox: {entry}):\n{recovery}\n");
        fs::write(dir.join("recipients.txt"), text).unwrap();
        let meta = format!("created = \"2026-08-30\"\naccess_control = \"any-biometry\"\nrecovery_recipient = \"{recovery}\"\nstrongbox_entry = \"{entry}\"\n");
        fs::write(dir.join("meta.toml"), meta).unwrap();
    }

    fn command(&self, args: &[&str], envs: &[(&str, &str)]) -> Command {
        let _ = fs::remove_file(self.tools.path().join("count"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-env"));
        cmd.current_dir(self.proj())
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.tools.path().display()))
            .env("HOME", self.home.path())
            .env("AI_ENV_DIR", self.ks())
            .env("AI_ENV_PASTE_STDIN", "1")
            .env("RIG_NTH", "1")
            .envs(envs.iter().copied())
            .args(args);
        cmd
    }

    /// `ai-env ARGS` in `proj`, with a line of `pastes` for each prompt.
    fn run(&self, args: &[&str], pastes: &[&str], envs: &[(&str, &str)]) -> Out {
        let input = self.tools.path().join("pastes");
        fs::write(&input, pastes.iter().map(|p| format!("{p}\n")).collect::<String>()).unwrap();
        let out = self.command(args, envs).stdin(fs::File::open(&input).unwrap()).output().unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        Out { code: out.status.code(), out: text(&out.stdout), err: text(&out.stderr) }
    }

    /// `keys rotate main --rekey .`
    fn rotate(&self, pastes: &[&str], envs: &[(&str, &str)]) -> Out {
        self.run(&["keys", "rotate", "main", "--rekey", "."], pastes, envs)
    }

    /// The pastes of a rotation from its beginning.
    fn pastes(&self) -> [&str; 2] {
        [&self.old, &self.new]
    }

    /// `proj/name`, sealed to `key` by `ai-env encrypt`.
    fn seal(&self, name: &str, key: &str, text: &str) -> PathBuf {
        let path = self.proj().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        let out = self.run(&["encrypt", "-k", key, path.to_str().unwrap()], &[], &[]);
        assert_eq!(out.code, Some(0), "{}", out.err);
        path
    }

    /// `a.env`, `b.env` and `sub/c.env`, sealed to `main`.
    fn three_files(&self) -> [PathBuf; 3] {
        ["a.env", "b.env", "sub/c.env"].map(|name| self.seal(name, "main", &plain(name)))
    }

    /// The key that opens `file`, by its tags.
    fn which(&self, file: &Path) -> String {
        let out = self.run(&["which", file.to_str().unwrap()], &[], &[]);
        assert_eq!(out.code, Some(0), "{}: {}", file.display(), out.err);
        out.out.trim().to_string()
    }

    /// `ai-env ARGS` where no file can grow past 4096 bytes, which a container
    /// has and no record or log line: the write of one ends in the middle, with
    /// ai-env killed (SIGXFSZ) or, `full` like a disk, with an error. Bash counts
    /// in 1024 bytes.
    fn cramped(&self, full: bool, args: &[&str], pastes: &[&str]) -> Out {
        self.forget_log();
        let input = self.tools.path().join("pastes");
        fs::write(&input, pastes.iter().map(|p| format!("{p}\n")).collect::<String>()).unwrap();
        let plain = self.command(args, &[]);
        let mut cmd = Command::new("/bin/bash");
        let ignore = if full { "trap '' XFSZ; " } else { "" };
        cmd.arg("-c").arg(format!("{ignore}ulimit -f 4; exec \"$0\" \"$@\"")).arg(plain.get_program()).args(plain.get_args());
        cmd.env_clear().envs(plain.get_envs().filter_map(|(k, v)| Some((k, v?)))).current_dir(self.proj());
        // As at a terminal: a Python program that runs the tests hands SIGXFSZ down ignored, and bash cannot undo that.
        // SAFETY: runs in the forked child before exec; signal(2) is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                libc::signal(libc::SIGXFSZ, libc::SIG_DFL);
                Ok(())
            });
        }
        let out = cmd.stdin(fs::File::open(&input).unwrap()).output().unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        Out { code: out.status.code(), out: text(&out.stdout), err: text(&out.stderr) }
    }

    /// The Strongbox name of the new pair's recovery identity.
    fn new_entry(&self) -> String {
        format!("ai-env: main recovery (…{})", &self.new_recipient[self.new_recipient.len() - 8..])
    }

    /// Every file of [`Self::three_files`] opens to what it held.
    fn all_open(&self, when: &str) {
        for name in ["a.env", "b.env", "sub/c.env"] {
            let out = self.run(&["show", name], &[], &[]);
            assert_eq!((out.code, out.out), (Some(0), plain(name)), "{when}, {name}: {}", out.err);
        }
    }

    fn whose(&self, files: &[PathBuf]) -> Vec<String> {
        files.iter().map(|f| self.which(f)).collect()
    }

    /// The names under `keys/`, everything there included.
    fn keys(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.ks().join("keys")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    /// The file the rig keeps `identity` in.
    fn saved(&self, identity: &str) -> PathBuf {
        let ids = fs::read_dir(self.tools.path().join("ids")).unwrap().map(|e| e.unwrap().path());
        ids.into_iter().find(|p| fs::read_to_string(p).unwrap().trim() == identity).expect("made by the rig's age-keygen")
    }

    fn log(&self) -> String {
        fs::read_to_string(self.tools.path().join("log")).unwrap_or_default()
    }

    /// The Touch IDs since [`Self::forget_log`], but for the throwaway key,
    /// which has none.
    fn touches(&self) -> usize {
        self.log().lines().filter(|l| l.starts_with("touch-id ") && !l.contains("/keys/trial/")).count()
    }

    fn forget_log(&self) {
        let _ = fs::remove_file(self.tools.path().join("log"));
    }

    /// Every file under HOME, with its mode.
    fn everything(&self) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, (u32, Vec<u8>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.insert(path.clone(), (mode(&path), fs::read(&path).unwrap()));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(self.home.path(), &mut out);
        out
    }

    fn main_recovery(&self) -> String {
        let meta = fs::read_to_string(self.key_dir("main/meta.toml")).unwrap();
        meta.lines().find_map(|l| l.strip_prefix("recovery_recipient = \"")).unwrap().trim_end_matches('"').to_string()
    }

    /// The state a finished rotation leaves.
    fn is_done(&self) {
        assert_eq!(self.keys(), ["main", "main-classic", "work"]);
        assert!(!self.key_dir("main").join("rotation.toml").exists());
        let recipients = fs::read_to_string(self.key_dir("main/recipients.txt")).unwrap();
        assert!(recipients.contains("\nage1tagpq1") && recipients.contains(&self.new_recipient), "{recipients}");
        assert!(fs::read_to_string(self.key_dir("main-classic/recipients.txt")).unwrap().contains("\nage1tag1"));
        assert_eq!(fs::read_to_string(self.ks().join("default")).unwrap(), "main");
    }
}

fn hybrid_identity_of((key, point): &(Vec<u8>, [u8; 33])) -> String {
    hybrid_identity(key, point)
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// What every early end says of the old recovery identity.
const KEEP: &str = "KEEP the OLD recovery identity of \"main\" (Strongbox: ai-env: main recovery): the new one does not open a file that was not re-encrypted, only the old one does";

/// A container's text without its payload.
fn around(text: &str) -> String {
    text.split_inclusive('\n').map(|l| if l.starts_with("AI_ENV_DATA=") { "AI_ENV_DATA=…\n" } else { l }).collect()
}

/// A whole rotation at a terminal: what is asked for and when, which files
/// move and what of them stays, what the keystore has afterwards, and that the
/// old key goes only when nothing needs it.
#[test]
fn a_rotation_moves_the_files_of_its_key_and_nothing_else() {
    let Some(rig) = Rig::new("a_rotation_moves_the_files_of_its_key_and_nothing_else") else { return };
    let [a, b, c] = rig.three_files();
    // Notes, a comment, a CRLF checkout and permissions are the user's.
    let noted = fs::read_to_string(&a).unwrap().replace("\nAI_ENV=1\n", "\n# ai-env-meta: kind=test\nAI_ENV=1\n");
    fs::write(&a, format!("# our staging values\n{noted}# end, without a newline")).unwrap();
    fs::write(&b, fs::read_to_string(&b).unwrap().replace('\n', "\r\n")).unwrap();
    fs::set_permissions(&b, fs::Permissions::from_mode(0o640)).unwrap();
    std::os::unix::fs::symlink(&a, rig.proj().join("link.env")).unwrap();
    let big = rig.seal("big.env", "main", &format!("B={}\n", "x".repeat(45_868)));
    let other = rig.seal("other.env", "work", "W=1\n");
    let before = [&a, &b, &c, &big, &other].map(|f| fs::read_to_string(f).unwrap());

    fs::remove_file(rig.tools.path().join("pq")).unwrap(); // a real new identity, read off the screen
    rig.forget_log();
    let mut cmd = rig.command(&["keys", "rotate", "main", "--rekey", "."], &[]);
    cmd.env_remove("AI_ENV_PASTE_STDIN");
    let mut term = Pty::start(cmd);
    let prompt = "Paste the recovery identity \"main\" has now (attempt 1/3): ";
    term.wait_for(prompt, |t| t.shown().contains(prompt));
    let (first, log) = (term.shown(), rig.log());
    for line in [
        format!("{}  (key \"main\")", a.display()),
        format!("{}  (key \"main\")", b.display()),
        format!("{}  (key \"main\")", c.display()),
        format!("{}  (key \"main\") — SKIPPED: it holds 45871 bytes, and a file sealed to the post-quantum key holds at most 45870", big.display()),
        format!("{}  (key \"work\": stays as it is)", other.display()),
        "4 file(s) of key \"main\": 3 to re-encrypt, 1 skipped".into(),
    ] {
        assert!(first.contains(&line), "{line} is not in: {first}");
    }
    assert!(!first.contains("link.env"), "a link to a file already listed: {first}");
    assert!(log.contains("/keys/trial/identity.txt") && !log.contains("any-biometry"), "tried first, nothing made: {log}");
    assert_eq!(rig.keys(), ["main", "work"]);
    term.paste(prompt, &rig.old);
    let (identity, shown) = term.ceremony();
    assert!(!shown.contains(&rig.old), "the old identity is never shown");
    let recipient = Command::new(rig.tools.path().join("age-keygen")).arg("-y").stdin(fs::File::open(rig.saved(&identity)).unwrap()).output().unwrap();
    let recipient = String::from_utf8(recipient.stdout).unwrap().trim().to_string();
    let entry = format!("ai-env: main recovery (…{})", &recipient[recipient.len() - 8..]);
    assert!(shown.contains(&format!("Create a Strongbox entry named:  {entry}\r\n")), "a name no other identity has");
    let told = shown.find(&format!("The recovery identity below is NEW. {KEEP}.")).expect("told to keep the old one");
    assert!(told < shown.find(&identity).unwrap(), "before the new one is shown");

    let after = [&a, &b, &c, &big, &other].map(|f| fs::read_to_string(f).unwrap());
    for (i, name) in ["a.env", "b.env", "sub/c.env"].into_iter().enumerate() {
        assert!(after[i] != before[i] && around(&after[i]) == around(&before[i]).replace("…\r\n", "…\n"), "{name}");
        let cont = ai_env_cli::container::read(&after[i]).unwrap();
        let age = ai_env_cli::age_cmd::AgeTool::probe().unwrap();
        assert_eq!(*age.decrypt_with_identity_string(&identity, &cont.data).unwrap(), plain(name).into_bytes());
        assert!(age.decrypt_with_identity_string(&rig.old, &cont.data).is_err(), "{name} still opens with the old key");
    }
    assert!(after[1].contains("AI_ENV=1\r\n") && after[1].split('\n').all(|l| l.is_empty() || l.ends_with('\r')), "CRLF as it was");
    assert_eq!((mode(&a), mode(&b)), (0o600, 0o640));
    assert_eq!(after[3..], before[3..], "too large, and another key's: as they were");
    assert!(fs::symlink_metadata(rig.proj().join("link.env")).unwrap().is_symlink());

    let log = rig.log();
    let touched: Vec<&str> = log.lines().filter(|l| l.starts_with("touch-id ") && !l.contains("/keys/trial/")).collect();
    assert_eq!(touched, [format!("touch-id {}", rig.key_dir("main/identity.txt").display())], "one Touch ID, the new key's");
    assert!(!log.contains("AGE-SECRET-KEY"), "no secret in argv");
    assert_eq!(rig.keys(), ["main", "main-classic", "work"]);
    let meta = fs::read_to_string(rig.key_dir("main/meta.toml")).unwrap();
    assert!(meta.contains("access_control = \"any-biometry\"") && meta.contains(&entry), "{meta}");
    assert_eq!(rig.whose(&[a, b, c, big.clone(), other]), ["main", "main", "main", "main-classic", "work"]);
    let said = shown.replace("\r\n", "\n");
    for line in [
        "3 file(s) re-encrypted by this run. Looked at: ",
        "Still sealed to the old key, \"main-classic\", which opens them as before:\n",
        &format!("  {} — it holds 45871 bytes", big.display()),
        &format!("{KEEP}. That goes for copies in git history and in backups too."),
        "replaced at its source",
    ] {
        assert!(said.contains(line), "{line:?} is not in the report");
    }

    // The old key waits for the last file.
    let refused = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert_eq!(refused.code, Some(1));
    assert!(refused.err.contains(&format!("{} — it holds 45871 bytes", big.display())), "{}", refused.err);
    assert!(refused.err.contains("KEEP its recovery identity too (Strongbox: ai-env: main recovery)"), "{}", refused.err);
    assert!(refused.err.contains(&format!("see what is left with: ai-env keys rotate main --rekey {}", rig.proj().display())), "{}", refused.err);
    let again = rig.rotate(&[], &[]);
    assert_eq!(again.code, Some(0), "the report, and nothing asked: {}", again.err);
    assert!(again.out.contains(&format!("{} — it holds", big.display())), "{}", again.out);
    assert!(again.out.contains(&format!("{}  (key \"main\": re-encrypted already)", rig.proj().join("a.env").display())), "{}", again.out);
    fs::remove_file(&big).unwrap();
    let again = rig.rotate(&[], &[]);
    assert!(again.code == Some(0) && again.out.contains("No file there needs the old key") && again.out.contains(KEEP), "{}", again.out);
    assert_eq!(rig.run(&["keys", "forget", "main-classic"], &[], &[]).code, Some(1), "--yes, as ever");
    let forgotten = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert_eq!(forgotten.code, Some(0), "{}", forgotten.err);
    assert_eq!(rig.keys(), ["main", "work"]);
    rig.all_open("without the old key");
}

/// A stop at any point, as a power cut makes it, leaves files that all open,
/// the doctor names the command to run, and that command finishes the rotation.
#[test]
fn a_stopped_rotation_goes_on_with_the_same_command() {
    let test = "a_stopped_rotation_goes_on_with_the_same_command";
    // Where: what is asked for afterwards, whose the three files are, the keys.
    let (seal, made) = ("/ks/keys/main-next/recipients.txt", ["main", "main-next", "work"].as_slice());
    for (at, nth, files, keys, pastes) in [
        (".rotating/keys/main-next/recipients.txt", "1", ["main"; 3], [".rotating", "main", "work"].as_slice(), 2),
        (seal, "1", ["main"; 3], made, 2),
        (seal, "2", ["main-next", "main", "main"], made, 2),
        (seal, "3", ["main-next", "main-next", "main"], made, 2),
        ("touch-id", "2", ["main"; 3], &["main", "main-classic", "work"], 0),
    ] {
        let Some(rig) = Rig::new(test) else { return };
        let when = format!("stopped at {at}, {nth}");
        let paths = rig.three_files();
        let other = rig.seal("other.env", "work", "W=1\n");
        let others = |when: &str| assert_eq!(rig.run(&["show", other.to_str().unwrap()], &[], &[]).out, "W=1\n", "{when}: another key's file");
        let out = rig.rotate(&rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", at), ("RIG_NTH", nth)]);
        assert_eq!(out.code, None, "{when}: {} {}", out.out, out.err);
        assert!(out.out.contains(KEEP), "{when}: said before the stop");
        others(&when);
        assert_eq!(rig.keys(), keys, "{when}");
        assert_eq!(rig.whose(&paths), files, "{when}");
        rig.all_open(&when);

        let doctor = rig.run(&["doctor"], &[], &[]).out;
        let go_on = format!("the rotation of key main is not finished (keep its old and its new recovery identity)  <- ai-env keys rotate main --rekey {}\n", rig.proj().display());
        let begun = !keys.contains(&".rotating");
        assert_eq!(doctor.matches(&go_on).count(), usize::from(begun), "{when}: {doctor}");
        assert_eq!(doctor.contains("key main is classic: "), !begun, "{when}: {doctor}");

        rig.forget_log();
        let out = rig.rotate(&rig.pastes()[..pastes], &[]);
        assert_eq!(out.code, Some(0), "{when}: {} {}", out.out, out.err);
        assert_eq!(out.err.matches("Paste ").count(), pastes, "{when}: {}", out.err);
        assert_eq!(rig.touches(), 1, "{when}");
        rig.is_done();
        assert_eq!(rig.whose(&paths), ["main"; 3], "{when}");
        rig.all_open(&format!("{when}, then finished"));
        others(&format!("{when}, then finished"));
    }
}

/// A stop between the two renames: no key has the name, both open their files,
/// nothing else can take the name, and the same command finishes.
#[cfg(target_os = "macos")]
#[test]
fn a_rotation_stopped_between_the_renames_goes_on() {
    let Some(rig) = Rig::new("a_rotation_stopped_between_the_renames_goes_on") else { return };
    let paths = rig.three_files();
    // The third file fails, so one file waits under each name.
    let seal = "/ks/keys/main-next/recipients.txt";
    let out = rig.rotate(&rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "3")]);
    assert_eq!(out.code, None, "{}", out.err);
    // A folder marked unchangeable cannot be renamed.
    let pair = rig.key_dir("main-next");
    let mark = |flag: &str| assert!(Command::new("/usr/bin/chflags").arg(flag).arg(&pair).status().unwrap().success());
    mark("uchg");
    let out = rig.rotate(&rig.pastes(), &[("RIG_DO", "fail"), ("RIG_AT", seal), ("RIG_NTH", "2")]);
    mark("nouchg");
    assert_eq!(out.code, Some(1), "{}", out.out);
    assert!(out.err.contains(KEEP) && out.err.contains("cannot rename key \"main-next\" to \"main\"") && out.err.contains("go on with: ai-env keys rotate main --rekey "), "{}", out.err);
    assert_eq!(rig.keys(), ["main-classic", "main-next", "work"]);
    assert_eq!(rig.whose(&paths), ["main-next", "main-next", "main-classic"]);
    rig.all_open("between the renames");
    assert!(rig.run(&["doctor"], &[], &[]).out.contains("the rotation of key main is not finished (keep its old and its new recovery identity)  <- ai-env keys rotate main --rekey "));

    let before = rig.everything();
    // A record that does not parse says nothing of a rotation: the old key would look like one nobody needs.
    let record = rig.key_dir("main-next/rotation.toml");
    let whole = fs::read_to_string(&record).unwrap();
    fs::write(&record, whole.replace('[', "")).unwrap();
    let out = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert!(out.code == Some(1) && out.err.contains(&format!("{} cannot be read", record.display())), "{} {}", out.out, out.err);
    fs::write(&record, whole).unwrap();
    assert!(rig.everything() == before, "refused, and nothing changed");
    for args in [
        ["keygen", "main", "--no-recovery"].as_slice(),
        &["keys", "restore", "main"],
        &["keys", "forget", "main-classic", "--yes"],
        &["keys", "forget", "main-next", "--yes"],
        &["rekey", ".", "--to", "main"],
    ] {
        let out = rig.run(args, &[], &[]);
        assert_eq!(out.code, Some(1), "{args:?}");
        assert!(out.err.contains("the rotation of \"main\" is not finished") && out.err.contains("finish it first: ai-env keys rotate main --rekey "), "{args:?}: {}", out.err);
    }
    assert!(rig.everything() == before, "refused, and nothing changed");

    let out = rig.rotate(&[], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    rig.is_done();
    assert!(out.out.contains(&format!("{} — not re-encrypted yet", paths[2].display())), "{}", out.out);
    // Once more takes the last file over.
    let out = rig.rotate(&rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert_eq!(rig.whose(&paths), ["main"; 3]);
    rig.all_open("finished");
}

/// A kill in the middle of a write leaves the file beside it whole, and what it
/// left stands in no later run's way: not beside a file, and not beside a
/// record. On a full disk the write fails instead: the files stay as they were.
#[test]
fn a_write_that_ends_in_the_middle_costs_nothing() {
    let Some(rig) = Rig::new("a_write_that_ends_in_the_middle_costs_nothing") else { return };
    let paths = rig.three_files();
    let seal = "/ks/keys/main-next/recipients.txt";
    assert_eq!(rig.rotate(&rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "1")]).code, None);
    let before = fs::read(&paths[0]).unwrap();
    let rotate = ["keys", "rotate", "main", "--rekey", "."];
    let out = rig.cramped(false, &rotate, &rig.pastes());
    assert_eq!(out.code, None, "killed: {} {}", out.out, out.err);
    let left: Vec<PathBuf> = fs::read_dir(rig.proj()).unwrap().map(|e| e.unwrap().path()).filter(|p| p.to_string_lossy().ends_with(".tmp")).collect();
    let [left] = &left[..] else { panic!("one unfinished write, not {left:?}") };
    assert_eq!((fs::metadata(left).unwrap().len(), fs::read(&paths[0]).unwrap() == before), (4096, true), "cut off, beside the file as it was");
    rig.all_open("killed in a write");

    let out = rig.cramped(true, &rotate, &rig.pastes());
    assert_eq!(out.code, Some(1), "{} {}", out.out, out.err);
    assert_eq!(out.err.matches("FAILED ").count(), 3, "{}", out.err);
    assert!(out.err.contains("a.env: File too large") && out.err.contains(KEEP), "{}", out.err);
    assert_eq!(rig.whose(&paths), ["main-classic"; 3]);
    rig.all_open("on a full disk");
    assert!(!left.exists(), "written over, and nothing left of it");

    // What a kill in the write of a record leaves, and one of a whole container.
    for unfinished in [rig.key_dir("main-classic/.replaced.toml.rotate.tmp"), rig.proj().join(".b.env.rotate.tmp")] {
        fs::copy(&paths[1], unfinished).unwrap();
    }
    fs::create_dir(rig.proj().join("more")).unwrap();
    let out = rig.run(&["keys", "rotate", "main", "--rekey", ".", "--rekey", "more"], &rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert!(!out.out.contains("rotate.tmp") && out.out.contains("3 file(s) of key \"main-classic\": 3 to re-encrypt"), "{}", out.out);
    assert_eq!(rig.whose(&paths), ["main"; 3]);
    assert!(!rig.everything().keys().any(|p| p.to_string_lossy().ends_with(".tmp")), "nothing left");
    assert!(fs::read_to_string(rig.key_dir("main-classic/replaced.toml")).unwrap().contains("/more\""));
}

/// A key folder that another command left half made (an identity.txt alone)
/// is named, and does not stand in the way of a rotation.
#[test]
fn a_half_made_key_does_not_stop_a_rotation() {
    let Some(rig) = Rig::new("a_half_made_key_does_not_stop_a_rotation") else { return };
    let paths = rig.three_files();
    let half = rig.key_dir("half");
    fs::create_dir(&half).unwrap();
    fs::write(half.join("identity.txt"), hybrid_identity_of(&rig.enclave_key())).unwrap();
    let out = rig.rotate(&rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert!(out.err.contains("key \"half\" has no ") && out.err.contains("its making was interrupted") && out.err.contains("ai-env keys forget half --yes"), "{}", out.err);
    fs::remove_dir_all(&half).unwrap();
    rig.is_done();
    assert_eq!(rig.whose(&paths), ["main"; 3]);
    rig.all_open("beside a half-made key");
}

/// The new pair's recipients.txt lost a line between two runs: nothing more is
/// sealed with it, by any way, before it is whole again.
#[test]
fn a_pair_without_one_of_its_recipients_seals_nothing() {
    let Some(rig) = Rig::new("a_pair_without_one_of_its_recipients_seals_nothing") else { return };
    let paths = rig.three_files();
    let seal = "/ks/keys/main-next/recipients.txt";
    assert_eq!(rig.rotate(&rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "2")]).code, None);
    let list = rig.key_dir("main-next/recipients.txt");
    let whole = fs::read_to_string(&list).unwrap();
    let without = |text: &str, start: &str| text.lines().filter(|l| !l.starts_with(start)).map(|l| format!("{l}\n")).collect::<String>();
    fs::write(&list, without(&whole, "age1pq1")).unwrap();
    let out = rig.rotate(&rig.pastes(), &[]);
    assert!(out.code == Some(1) && out.err.contains("does not list the recipient of key \"main-next\"'s own recovery identity") && !out.err.contains("Paste "), "{}", out.err);
    assert_eq!(rig.whose(&paths), ["main-next", "main", "main"]);

    // `rekey --to`: back to a classic key that lost its line, then with it.
    fs::write(&list, whole).unwrap();
    let list = rig.key_dir("main/recipients.txt");
    let whole = fs::read_to_string(&list).unwrap();
    fs::write(&list, without(&whole, rig.main_recovery().as_str())).unwrap();
    rig.forget_log();
    let out = rig.run(&["rekey", ".", "--to", "main"], &[], &[]);
    assert!(out.code == Some(1) && out.err.contains("does not list the recipient of key \"main\"'s own recovery identity") && rig.touches() == 0, "{}", out.err);
    fs::write(&list, whole).unwrap();
    let out = rig.rotate(&rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    rig.is_done();
    rig.all_open("whole again");
}

/// Ctrl-C at the ceremony: the half-made pair is nowhere a file could be
/// sealed to it, every command works as before, and the next run begins anew.
#[test]
fn a_rotation_stopped_in_the_ceremony_begins_anew() {
    let Some(rig) = Rig::new("a_rotation_stopped_in_the_ceremony_begins_anew") else { return };
    rig.three_files();
    let other = rig.seal("other.env", "work", "W=1\n");
    let mut cmd = rig.command(&["keys", "rotate", "main", "--rekey", "."], &[]);
    cmd.env_remove("AI_ENV_PASTE_STDIN");
    let mut term = Pty::start(cmd);
    term.paste("has now (attempt 1/3): ", &rig.old);
    let back = "Paste the recovery identity back to confirm you saved it (attempt 1/3): ";
    term.wait_for(back, |t| t.shown().contains(back) && !t.echoes());
    term.type_text("\x03");
    let (status, _) = term.finish();
    assert!(!status.success(), "{status}");
    assert_eq!(rig.keys(), [".rotating", "main", "work"]);
    let half = rig.key_dir(".rotating/keys/main-next");
    assert!(half.join("identity.txt").exists() && !half.join("recipients.txt").exists(), "a key half made");
    rig.all_open("after Ctrl-C");
    assert_eq!(rig.run(&["show", other.to_str().unwrap()], &[], &[]).out, "W=1\n");
    fs::write(half.join(".recipients.txt.tmp"), "").unwrap(); // as a kill in its write would leave
    let listed = rig.run(&["keys", "list"], &[], &[]).out;
    assert!(listed.lines().count() == 2 && listed.contains("main") && listed.contains("work"), "{listed}");

    let out = rig.rotate(&rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    rig.is_done();
    rig.all_open("begun anew");
}

/// A Touch ID that is cancelled or fails leaves the last state but one: the
/// same command asks for it again, and nothing else.
#[test]
fn a_touch_id_that_fails_is_asked_for_again() {
    let Some(rig) = Rig::new("a_touch_id_that_fails_is_asked_for_again") else { return };
    rig.three_files();
    let touch = |what| [("RIG_DO", what), ("RIG_AT", "touch-id"), ("RIG_NTH", "all")];
    let out = rig.rotate(&rig.pastes(), &[("RIG_DO", "cancel"), ("RIG_AT", "/keys/main/identity.txt")]);
    assert_eq!(out.code, Some(3), "{}", out.err);
    assert!(out.err.contains(KEEP) && out.err.contains("Try again with: ai-env keys rotate main --rekey ") && !out.err.contains("if it never does"), "{}", out.err);
    rig.all_open("cancelled");
    let out = rig.rotate(&[], &touch("fail"));
    assert_eq!(out.code, Some(1), "{}", out.err);
    let anew = format!("if it never does, make another enclave key: ai-env keys forget main --yes, then with the NEW recovery identity ai-env keys restore main --access-control any-biometry --rekey {}", rig.proj().display());
    assert!(out.err.contains(&anew) && !out.err.contains("added to the key"), "{}", out.err);
    assert!(rig.key_dir("main/rotation.toml").exists());
    let kept = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert!(kept.code == Some(1) && kept.err.contains("is not finished and needs \"main-classic\""), "{}", kept.err);
    let out = rig.rotate(&[], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    rig.is_done();
}

/// A file whose successor is wrong, that changes meanwhile or cannot be
/// written stays as it was and is reported; the others move, and the same
/// command takes it over once the cause is gone.
#[test]
fn a_file_that_fails_stays_as_it_was() {
    let seal = "/ks/keys/main-next/recipients.txt";
    for (what, why) in [
        ("tamper", "sealed to the new key it does not open to the same bytes"),
        ("half", "age did not seal it to the enclave key of \"main-next\""),
        ("fail", "the rig fails here"),
        ("edit", "it was changed while it was re-encrypted"),
        ("read-only", "Permission denied"),
    ] {
        let Some(rig) = Rig::new("a_file_that_fails_stays_as_it_was") else { return };
        let paths = rig.three_files();
        let failing = if what == "read-only" { &paths[2] } else { &paths[1] };
        let before = fs::read_to_string(failing).unwrap();
        let folder = paths[2].parent().unwrap();
        let allow = |mode| fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
        if what == "read-only" {
            allow(0o500);
        }
        let file = paths[1].to_str().unwrap();
        let out = rig.rotate(&rig.pastes(), &[("RIG_DO", what), ("RIG_AT", seal), ("RIG_NTH", "2"), ("RIG_FILE", file)]);
        allow(0o700);
        assert_eq!(out.code, Some(1), "{what}: {}", out.err);
        assert!(out.err.contains(&format!("FAILED {} — ", failing.display())) && out.err.contains(why), "{what}: {}", out.err);
        assert!(out.err.contains("1 file(s) named above could not be re-encrypted and stay sealed to the old key, \"main-classic\""), "{what}: {}", out.err);
        assert!(out.err.contains(KEEP), "{what}: {}", out.err);
        assert!(out.out.contains("2 file(s) re-encrypted") && out.out.contains(&format!("  {} — it failed: ", failing.display())), "{what}: {}", out.out);
        let edited = if what == "edit" { "# edited\n" } else { "" };
        assert_eq!(fs::read_to_string(failing).unwrap(), before + edited, "{what}");
        rig.is_done();
        let whose = |failed: &str| paths.iter().map(|p| if p == failing { failed } else { "main" }.to_string()).collect::<Vec<_>>();
        assert_eq!(rig.whose(&paths), whose("main-classic"), "{what}");
        rig.all_open(what);

        rig.forget_log();
        let out = rig.rotate(&rig.pastes(), &[]);
        assert_eq!(out.code, Some(0), "{what}: {}", out.err);
        assert_eq!(rig.whose(&paths), whose("main"), "{what}");
        assert_eq!(rig.touches(), 0, "{what}: the key has proven itself");
        rig.all_open(&format!("{what}, taken over"));
    }
}

/// A wrong identity is asked for again, three times in all: then the rotation
/// ends with nothing made, or, going on, with nothing more done. A closed
/// output ends it too, before anything is made.
#[test]
fn a_wrong_paste_changes_nothing() {
    let Some(rig) = Rig::new("a_wrong_paste_changes_nothing") else { return };
    rig.three_files();
    let before = rig.everything();
    let (stranger, _) = rig.identity("-pq=false");
    let cut = &rig.old[..rig.old.len() - 1];
    let out = rig.rotate(&[&stranger, cut, &rig.new], &[]);
    assert_eq!(out.code, Some(1));
    assert_eq!((out.err.matches("that is another identity").count(), out.err.matches("not a valid AGE-SECRET-KEY").count()), (2, 1), "{}", out.err);
    assert!(out.err.contains("was not given — nothing was changed") && !out.err.contains("KEEP"), "{}", out.err);
    for secret in [&stranger, cut, &rig.new] {
        assert!(!out.err.contains(secret) && !out.out.contains(secret), "no paste is repeated");
    }
    assert!(rig.everything() == before, "nothing made, nothing changed");

    let mut child = rig.command(&["keys", "rotate", "main", "--rekey", "."], &[]);
    let mut child = child.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    drop(child.stdout.take());
    let closed = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&closed.stderr);
    assert!(closed.status.code() == Some(1) && said.contains("the output was closed before the rotation was done"), "{said}");
    assert!(rig.everything() == before);

    // The new one is asked for when a rotation goes on: here, in the middle.
    let seal = "/ks/keys/main-next/recipients.txt";
    assert_eq!(rig.rotate(&rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "2")]).code, None);
    let before = rig.everything();
    let out = rig.rotate(&rig.pastes(), &[("RIG_PLUGIN_VERSION", "v0.1.4")]);
    assert!(out.code == Some(1) && out.err.contains("age-plugin-se 0.1.4 is too old") && !out.err.contains("Paste "), "{}", out.err);
    let out = rig.rotate(&[&rig.old, &rig.old, "", &stranger], &[]);
    assert_eq!(out.code, Some(1));
    assert!(out.err.contains(&format!("the NEW recovery identity of \"main\" (Strongbox: {}) was not given — nothing was changed. Without it: ai-env rekey DIR --to main", rig.new_entry())), "{}", out.err);
    assert!(out.err.contains(KEEP), "{}", out.err);
    assert!(rig.everything() == before);
    rig.all_open("in the middle");
}

/// What a rotation cannot do is said before anything is asked for or made.
#[test]
fn a_rotation_is_refused_before_anything_is_asked_for() {
    let Some(rig) = Rig::new("a_rotation_is_refused_before_anything_is_asked_for") else { return };
    rig.three_files();
    let file = |name: &str, text: &str| {
        let path = rig.home.path().join(name);
        fs::write(&path, text).unwrap();
        path.display().to_string()
    };
    let work = fs::read_to_string(rig.key_dir("work/recipients.txt")).unwrap();
    let work = work.lines().find(|l| l.starts_with("age1tagpq1")).unwrap();
    let (classic, private) = (x25519_recipient(), rig.identity("-pq").0);
    let long = "k".repeat(60);
    rig.key(&long, &keystore_identity(&tag_recipient(&rig.enclave_key().1)), &[&tag_recipient(&rig.enclave_key().1), &classic]);
    rig.key("bare", &keystore_identity(&tag_recipient(&rig.enclave_key().1)), &[&tag_recipient(&rig.enclave_key().1), "#"]);
    fs::write(rig.key_dir("bare/meta.toml"), "created = \"2026-08-30\"\naccess_control = \"none\"\n").unwrap();
    let with = |path: &str| vec!["--rekey".to_string(), ".".into(), "--recipient-file".into(), path.into()];
    let here = || vec!["--rekey".to_string(), ".".into()];
    let before = rig.everything();
    let refused = |key: &str, args: Vec<String>, envs: &[(&str, &str)], code: i32, why: &str| {
        let mut all = vec!["keys", "rotate", key];
        all.extend(args.iter().map(String::as_str));
        let out = rig.run(&all, &[], envs);
        assert_eq!(out.code, Some(code), "{why}: {} {}", out.out, out.err);
        assert!(out.err.contains(why), "{why:?} is not in: {}", out.err);
        assert!(!out.err.contains("Paste ") && !out.err.contains(&private), "{why}: {}", out.err);
    };
    refused("none", here(), &[], 4, "key \"none\" does not exist");
    refused("main", vec![], &[], 2, "--rekey <DIR>");
    refused("main", vec!["--rekey".into(), "nowhere".into()], &[], 1, "nowhere: not a readable directory");
    refused("bare", here(), &[], 1, "key \"bare\" has no recovery identity");
    refused(&long, here(), &[], 1, "invalid key name");
    refused("main", [here(), vec!["--label".into(), "x".into()]].concat(), &[], 2, "--recipient-file");
    refused("main", with(&file("missing", "")), &[], 1, "names no recipient");
    refused("main", with(&file("classic", &format!("# a server\n{classic}\n"))), &[], 1, "classic, line 2: not a post-quantum recipient");
    refused("main", with(&file("private", &format!("{private}\n"))), &[], 1, "holds a PRIVATE identity");
    refused("main", with(&file("own", &format!("{work}\n"))), &[], 1, "a recipient of --recipient-file is key \"work\" of this Mac");
    refused("main", here(), &[("RIG_MACOS", "15.6")], 1, "needs macOS 26 or newer");
    refused("main", here(), &[("RIG_PLUGIN_VERSION", "v0.1.4")], 1, "age-plugin-se 0.1.4 is too old");
    refused("main", here(), &[("RIG_TRIAL", "fails")], 1, "the trial of a post-quantum key on this Mac failed, so nothing was changed: ");
    refused("main", here(), &[("RIG_DO", "tamper"), ("RIG_AT", "/keys/trial/recipients.txt")], 1, "what was sealed did not open to the same bytes");
    for (half, line) in [("Secure Enclave key", 2), ("recovery identity", 4)] {
        let path = rig.key_dir("main/recipients.txt");
        let whole = fs::read_to_string(&path).unwrap();
        fs::write(&path, whole.lines().enumerate().filter(|(n, _)| *n != line).map(|(_, l)| format!("{l}\n")).collect::<String>()).unwrap();
        refused("main", here(), &[], 1, &format!("does not list the recipient of key \"main\"'s own {half}"));
        fs::write(&path, whole).unwrap();
    }
    let held = fs::File::open(rig.ks().join("keys")).unwrap();
    held.lock().unwrap();
    refused("main", here(), &[], 1, "another ai-env is changing keys or files of a rotation");
    // Not only closed: a child another test starts has a copy of the lock's file until its exec.
    held.unlock().unwrap();
    for name in ["main-next", "main-classic"] {
        fs::rename(rig.key_dir("work"), rig.key_dir(name)).unwrap();
        refused("main", here(), &[], 1, &format!("a rotation of \"main\" needs the name \"{name}\", and a key that is not from one has it"));
        fs::rename(rig.key_dir(name), rig.key_dir("work")).unwrap();
    }
    let out = rig.run(&["keys", "rotate", "work", "--rekey", "."], &[], &[]);
    assert!(out.code == Some(0) && out.out.contains("key \"work\" is post-quantum already — nothing to rotate"), "{}", out.err);
    for name in ["missing", "classic", "private", "own"] {
        fs::remove_file(rig.home.path().join(name)).unwrap();
    }
    assert!(rig.everything() == before, "nothing made, nothing changed");
}

/// `--recipient-file` puts others on the new key, with a note; whom the old key
/// had and the new one cannot is named first. Later the same command may
/// repeat them, and another is `keys add-recipient`'s to add.
#[test]
fn a_rotation_adds_recipients_and_names_those_it_drops() {
    let Some(rig) = Rig::new("a_rotation_adds_recipients_and_names_those_it_drops") else { return };
    let dropped = rig.identity("-pq=false").1;
    let added = rig.run(&["keys", "add-recipient", "main", &dropped, "--label", "the old server"], &[], &[]);
    assert_eq!(added.code, Some(0), "{}", added.err);
    rig.three_files();
    let ((server, recipient), (_, second)) = (rig.identity("-pq"), rig.identity("-pq"));
    let list = |name: &str, recipient: &str| {
        let path = rig.home.path().join(name);
        fs::write(&path, format!("# servers\n{}\n", recipient.to_uppercase())).unwrap();
        path.display().to_string()
    };
    let (one, two) = (list("one", &recipient), list("two", &second));
    let args = |file: &str| ["keys", "rotate", "main", "--rekey", ".", "--recipient-file", file, "--label", "the new server"].map(str::to_string);
    let run = |file: &str, pastes: &[&str], envs: &[(&str, &str)]| {
        let args = args(file);
        rig.run(&args.iter().map(String::as_str).collect::<Vec<_>>(), pastes, envs)
    };
    let out = run(&one, &rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", "/ks/keys/main-next/recipients.txt"), ("RIG_NTH", "2")]);
    assert_eq!(out.code, None);
    assert!(out.out.contains(&format!("DROPPED: {dropped} (added ")) && out.out.contains(": the old server) is a classic recipient"), "{}", out.out);
    let recipients = fs::read_to_string(rig.key_dir("main-next/recipients.txt")).unwrap();
    assert!(recipients.contains(&format!(": the new server\n{recipient}\n")) && !recipients.contains(&dropped), "{recipients}");

    let out = run(&two, &[], &[]);
    assert!(out.code == Some(1) && out.err.contains("the new pair of \"main\" is made already, without the recipient age1pq1"), "{}", out.err);
    let late = rig.identity("-pq=false").1;
    assert_eq!(rig.run(&["keys", "add-recipient", "main", &late], &[], &[]).code, Some(0));
    let out = run(&one, &rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert!(out.out.contains(&format!("DROPPED: {late} (")), "one added meanwhile is named too: {}", out.out);
    rig.is_done();
    let age = ai_env_cli::age_cmd::AgeTool::probe().unwrap();
    for name in ["a.env", "b.env", "sub/c.env"] {
        let cont = ai_env_cli::container::read(&fs::read_to_string(rig.proj().join(name)).unwrap()).unwrap();
        assert_eq!(*age.decrypt_with_identity_string(&server, &cont.data).unwrap(), plain(name).into_bytes());
    }
}

/// `rekey --to NAME` takes over the old key's files with a Touch ID each, and
/// no other file; before the renames it takes them back to the classic key, for
/// a user who lost the new identity, whose pair can then go.
#[test]
fn rekey_to_moves_files_between_the_keys_of_a_rotation() {
    let Some(rig) = Rig::new("rekey_to_moves_files_between_the_keys_of_a_rotation") else { return };
    let paths = rig.three_files();
    let none = rig.run(&["rekey", ".", "--to", "main"], &[], &[]);
    assert!(none.code == Some(1) && none.err.contains("\"main\" has replaced none"), "{}", none.err);

    let seal = "/ks/keys/main-next/recipients.txt";
    assert_eq!(rig.rotate(&rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "3")]).code, None);
    assert_eq!(rig.whose(&paths), ["main-next", "main-next", "main"]);
    for (name, why) in [("main", "is not finished and needs \"main\""), ("main-next", "2 file(s) named above still need key \"main-next\"")] {
        let kept = rig.run(&["keys", "forget", name, "--yes"], &[], &[]);
        assert!(kept.code == Some(1) && kept.err.contains(why), "{name}: {}", kept.err);
    }
    rig.forget_log();
    let back = rig.run(&["rekey", ".", "--to", "main"], &[], &[]);
    assert_eq!(back.code, Some(0), "{}", back.err);
    assert!(back.out.contains(&format!("KEEP the recovery identity of \"main-next\" (Strongbox: {}): the one of \"main\" does not open a file still sealed to that key", rig.new_entry())), "{}", back.out);
    assert_eq!((rig.whose(&paths), rig.touches()), (vec!["main".to_string(); 3], 2));
    rig.all_open("back");
    assert_eq!(rig.run(&["keys", "forget", "main-next", "--yes"], &[], &[]).code, Some(0));
    assert_eq!(rig.keys(), ["main", "work"]);

    // Forward: files that turn up after the rotation.
    let late = rig.home.path().canonicalize().unwrap().join("late");
    fs::create_dir(&late).unwrap();
    let moved: Vec<PathBuf> = (0..11).map(|n| late.join(format!("{n:02}.env"))).collect();
    let [first, ..] = &paths;
    for path in &moved {
        fs::copy(first, path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let other = rig.seal("../late/work.env", "work", "W=1\n");
    let out = rig.rotate(&rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    rig.is_done();
    let to = |more: &[&str], envs: &[(&str, &str)]| rig.run(&[&["rekey", late.to_str().unwrap(), "--to", "main"], more].concat(), &[], envs);
    let before = rig.everything();
    rig.forget_log();
    let dry = to(&["--dry-run"], &[]);
    assert!(dry.code == Some(0) && dry.out.contains("(dry run: 11 file(s) would be re-encrypted to key \"main\")"), "{}", dry.err);
    let many = to(&[], &[]);
    assert!(many.code == Some(1) && many.err.contains("11 files — that is 11 Touch ID prompts"), "{}", many.err);
    assert!(rig.everything() == before && rig.touches() == 0);
    let plugin = to(&["--yes"], &[("RIG_PLUGIN_VERSION", "v0.1.4")]);
    assert!(plugin.code == Some(1) && plugin.err.contains("age-plugin-se 0.1.4 is too old"), "{}", plugin.err);
    assert!(rig.everything() == before && rig.touches() == 0);
    let wrong = to(&["--yes"], &[("RIG_DO", "tamper"), ("RIG_AT", "/keys/main/recipients.txt")]);
    assert!(wrong.code == Some(1) && wrong.err.contains("sealed to key \"main\" it has not the same length") && wrong.err.contains("after 0 of 11 file(s)"), "{}", wrong.err);
    assert!(rig.everything() == before);
    let stopped = to(&["--yes"], &[("RIG_DO", "cancel"), ("RIG_AT", "touch-id"), ("RIG_NTH", "3")]);
    assert!(stopped.code == Some(3) && stopped.err.contains("after 2 of 11 file(s)"), "{}", stopped.err);
    assert!(stopped.err.contains("KEEP the recovery identity of \"main-classic\" (Strongbox: ai-env: main recovery): the one of \"main\" does not open a file still sealed to that key"), "{}", stopped.err);
    let rest = to(&["--yes"], &[]);
    assert_eq!(rest.code, Some(0), "{}", rest.err);
    assert_eq!(rig.whose(&moved), vec!["main"; 11]);
    assert_eq!((rig.which(&other), mode(&moved[0])), ("work".into(), 0o644));
    assert_eq!(rig.run(&["show", moved[4].to_str().unwrap()], &[], &[]).out, plain("a.env"));
}

/// A file the rotation was not told of opens with the old recovery identity
/// alone, once its old key is gone: `keys restore NAME --rekey DIR` takes it over
/// with that identity, while the old key is still there and after it.
#[test]
fn the_old_identity_takes_over_what_a_rotation_did_not_reach() {
    let Some(rig) = Rig::new("the_old_identity_takes_over_what_a_rotation_did_not_reach") else { return };
    rig.three_files();
    let old = rig.main_recovery();
    let late = rig.seal("../late/late.env", "main", "L=1\n");
    let sealed = fs::read(&late).unwrap();
    assert_eq!(rig.rotate(&rig.pastes(), &[]).code, Some(0));
    for classic in ["there", "gone"] {
        if classic == "gone" {
            fs::write(&late, &sealed).unwrap();
            assert_eq!(rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]).code, Some(0));
        }
        rig.forget_log();
        let out = rig.run(&["keys", "restore", "main", "--rekey", "../late"], &[&rig.old], &[]);
        assert_eq!(out.code, Some(0), "{classic}: {}", out.err);
        assert!(out.out.contains("this is the OLD recovery identity of key \"main\"") && !out.err.contains("Type yes"), "{classic}: {}", out.out);
        assert_eq!((rig.which(&late), rig.touches()), ("main".into(), 0), "{classic}");
        assert_eq!(rig.run(&["show", late.to_str().unwrap()], &[], &[]).out, "L=1\n", "{classic}");
    }
    rig.all_open("as the rotation left them");

    // The commands that take files over from a key that is gone name this one.
    let way = "opens with its OLD recovery identity, one sealed to an earlier enclave key of this pair with the one it has now: ai-env keys restore main --rekey DIR takes either";
    let out = rig.run(&["keys", "rotate", "main", "--rekey", "../late"], &[], &[]);
    assert!(out.code == Some(0) && out.out.contains("nothing to rotate") && out.out.contains(way), "{} {}", out.out, out.err);
    let out = rig.run(&["rekey", "../late", "--to", "main"], &[], &[]);
    assert!(out.code == Some(1) && out.err.contains("has replaced none that is here") && out.err.contains(way), "{}", out.err);
    // The key that is gone comes back by no mistake: its files are the new pair's,
    // whatever other key has its identity too.
    fs::create_dir(rig.key_dir("shop")).unwrap();
    for file in ["identity.txt", "recipients.txt", "meta.toml"] {
        fs::copy(rig.key_dir("work").join(file), rig.key_dir("shop").join(file)).unwrap();
    }
    let meta = fs::read_to_string(rig.key_dir("shop/meta.toml")).unwrap();
    let line = meta.lines().find(|l| l.starts_with("recovery_recipient")).unwrap();
    fs::write(rig.key_dir("shop/meta.toml"), meta.replace(line, &format!("recovery_recipient = \"{old}\""))).unwrap();
    let out = rig.run(&["keys", "restore", "main-classic"], &[&rig.old], &[]);
    assert!(out.code == Some(1) && out.err.contains("that is the OLD recovery identity of key \"main\", and a rotation of \"main\" needs the name \"main-classic\" for itself. \"main\" takes over the files it opens: ai-env keys restore main --rekey DIR"), "{}", out.err);
}

/// An OLD identity that another key here has too takes a file for `main` only
/// after a `yes`: it may be the other one's, from before its enclave key.
#[test]
fn an_old_identity_two_keys_have_is_asked_about() {
    let Some(rig) = Rig::new("an_old_identity_two_keys_have_is_asked_about") else { return };
    rig.three_files();
    let recovery = rig.main_recovery();
    let shop = || {
        let tag = tag_recipient(&rig.enclave_key().1);
        rig.key("shop", &keystore_identity(&tag), &[&tag, &recovery]);
    };
    shop();
    let shops = rig.seal("../shop/s.env", "shop", "S=1\n");
    shop(); // another enclave key: the file is no key's here now
    assert_eq!(rig.rotate(&rig.pastes(), &[]).code, Some(0));
    let sweep = |key: &str, lines: &[&str]| rig.run(&["keys", "restore", key, "--rekey", "../shop"], lines, &[]);
    let before = fs::read(&shops).unwrap();
    let out = sweep("main", &[&rig.old, "no"]);
    assert!(out.code == Some(1) && out.out.contains("this is the OLD recovery identity of key \"main\""), "{} {}", out.out, out.err);
    assert!(out.err.contains("It opens:\n  ../shop/s.env\n") && out.err.contains("Key \"shop\" here has this recovery identity. For its files answer no, then:\nai-env keys restore shop --rekey DIR."), "{}", out.err);
    assert!(fs::read(&shops).unwrap() == before);
    let out = sweep("shop", &[&rig.old]);
    assert!(out.code == Some(0) && !out.err.contains("Type yes"), "{}", out.err);
    assert_eq!(rig.which(&shops), "shop");
    // The `yes` is for the files listed: one that came in meanwhile stays.
    fs::write(&shops, &before).unwrap();
    let envs = [("RIG_DO", "copy"), ("RIG_AT", "age -d -i /dev/fd/"), ("RIG_FILE", shops.to_str().unwrap())];
    let out = rig.run(&["keys", "restore", "main", "--rekey", "../shop"], &[&rig.old, "yes"], &envs);
    let copy = shops.with_file_name("copy.env");
    assert!(out.code == Some(1) && !out.err.contains("  ../shop/copy.env\n"), "{} {}", out.out, out.err);
    assert!(out.err.contains("FAILED ../shop/copy.env — the pasted identity opens it, and it was not among the files listed"), "{}", out.err);
    assert!(rig.which(&shops) == "main" && fs::read(&copy).unwrap() == before);
}

/// The old key of a rotation says whose its recovery identity was, also with a
/// meta that does not parse: no question about files it alone opens.
#[test]
fn the_old_keys_list_names_its_identity_without_its_meta() {
    let Some(rig) = Rig::new("the_old_keys_list_names_its_identity_without_its_meta") else { return };
    rig.three_files();
    let late = rig.seal("../late/late.env", "main", "L=1\n");
    assert_eq!(rig.rotate(&rig.pastes(), &[]).code, Some(0));
    // Another pair with another recovery identity: its meta names the one before, no longer the classic key's.
    assert_eq!(rig.run(&["keys", "forget", "main", "--yes"], &[], &[]).code, Some(0));
    let (third, recipient) = rig.identity("-pq");
    fs::write(rig.tools.path().join("pq"), format!("# public key: {recipient}\n{third}\n")).unwrap();
    // Nothing here says whose the forgotten pair's identity was: its files are asked about.
    let out = rig.run(&["keys", "restore", "main", "--new-recovery", "--rekey", "."], &[&rig.new, "yes", &third], &[]);
    assert_eq!(out.code, Some(0), "{} {}", out.out, out.err);
    let meta = fs::read_to_string(rig.key_dir("main/meta.toml")).unwrap();
    assert!(meta.contains(&format!("replaced_recovery = \"{}\"", rig.new_recipient)), "{meta}");
    fs::write(rig.key_dir("main-classic/meta.toml"), "created = \n").unwrap();
    let out = rig.run(&["keys", "restore", "main", "--rekey", "../late"], &[&rig.old], &[]);
    assert!(out.code == Some(0) && out.out.contains("this is the OLD recovery identity of key \"main\"") && !out.err.contains("Type yes"), "{} {}", out.out, out.err);
    assert_eq!(rig.which(&late), "main");
}

/// The way out when the new enclave key never opens a file, as the rotation
/// prints it: another enclave key for the NEW identity, with the old one's
/// access control. The OLD identity is no answer there, and later it still
/// takes over what the rotation did not reach.
#[test]
fn a_dead_enclave_key_is_made_anew() {
    let Some(rig) = Rig::new("a_dead_enclave_key_is_made_anew") else { return };
    let paths = rig.three_files();
    let late = rig.seal("../late/late.env", "main", "L=1\n");
    let server = rig.home.path().join("server");
    fs::write(&server, format!("{}\n", rig.identity("-pq").1)).unwrap();
    let args = ["keys", "rotate", "main", "--rekey", ".", "--rekey", "sub", "--recipient-file", server.to_str().unwrap()];
    let out = rig.run(&args, &rig.pastes(), &[("RIG_DO", "fail"), ("RIG_AT", "/keys/main/identity.txt")]);
    assert_eq!(out.code, Some(1), "{}", out.err);
    let proj = rig.proj().display().to_string();
    let anew = format!("ai-env keys forget main --yes, then with the NEW recovery identity ai-env keys restore main --access-control any-biometry --rekey {proj}, ai-env keys restore main --rekey {proj}/sub. The 1 recipient(s) added to the key go with it: note them before (ai-env keys show main) and add them again (ai-env keys add-recipient main RECIPIENT --rekey DIR)");
    assert!(out.err.contains(&anew), "{}", out.err);

    assert_eq!(rig.run(&["keys", "forget", "main", "--yes"], &[], &[]).code, Some(0));
    let restore = ["keys", "restore", "main", "--access-control", "any-biometry", "--rekey", "."];
    let out = rig.run(&restore, &[&rig.old], &[]);
    assert!(out.code == Some(1) && out.err.contains("that is the OLD recovery identity of \"main\": a rotation replaced it, and key \"main-classic\" has it") && out.err.contains("nothing was created"), "{}", out.err);
    assert_eq!(rig.keys(), ["main-classic", "work"]);
    let out = rig.run(&restore, &[&rig.new], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    rig.is_done();
    assert_eq!(rig.whose(&paths), ["main"; 3]);
    let meta = fs::read_to_string(rig.key_dir("main/meta.toml")).unwrap();
    assert!(meta.contains("access_control = \"any-biometry\"\n") && meta.contains("replaced_recovery = \"age1"), "{meta}");

    let out = rig.run(&["keys", "restore", "main", "--rekey", "../late"], &[&rig.old], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert_eq!(rig.which(&late), "main");
    rig.all_open("with another enclave key");
    // Both of the pair's identities lost: another pair, and the OLD one opens its files.
    assert_eq!(rig.run(&["keys", "forget", "main", "--yes"], &[], &[]).code, Some(0));
    let left = rig.seal("../late/left.env", "main-classic", "L=2\n");
    fs::remove_dir_all(rig.key_dir("work")).unwrap();
    fs::write(rig.tools.path().join("enclave/key3"), hybrid_identity_of(&rig.enclave_key())).unwrap();
    let out = rig.run(&["keys", "restore", "main", "--new-recovery", "--rekey", "../late"], &[&rig.old, &rig.new], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert_eq!(rig.which(&left), "main");
}

/// A sweep takes no file that another key here opens, whatever identity opens
/// it: here one of `shop`'s, which has `main`'s recovery recipient too.
#[test]
fn a_sweep_leaves_the_files_of_other_keys() {
    let Some(rig) = Rig::new("a_sweep_leaves_the_files_of_other_keys") else { return };
    rig.three_files();
    let tag = tag_recipient(&rig.enclave_key().1);
    rig.key("shop", &keystore_identity(&tag), &[&tag, &rig.identity("-pq=false").1]);
    let list = rig.key_dir("shop/recipients.txt");
    fs::write(&list, format!("{}{}\n", fs::read_to_string(&list).unwrap(), rig.main_recovery())).unwrap();
    let shops = rig.seal("shop.env", "shop", "S=1\n");
    let late = rig.seal("../late/late.env", "main", "L=1\n");
    assert_eq!(rig.rotate(&rig.pastes(), &[]).code, Some(0));
    fs::rename(&late, rig.proj().join("late.env")).unwrap();
    let before = fs::read(&shops).unwrap();
    let out = rig.run(&["keys", "restore", "main", "--rekey", "."], &[&rig.old], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert!(out.err.contains("skipping ./shop.env — belongs to key \"shop\", not \"main\""), "{}", out.err);
    assert!(fs::read(&shops).unwrap() == before && rig.which(&rig.proj().join("late.env")) == "main");
    // That key is here, and nothing was left for the OLD identity: it is still one to keep.
    let out = rig.run(&["keys", "restore", "main", "--rekey", "."], &[&rig.old], &[]);
    assert!(out.code == Some(0) && out.out.contains("needs this OLD recovery identity. KEEP it all the same") && !out.out.contains("WARNING"), "{}", out.out);
}

/// Neither key of a rotation goes while a folder the rotation was given cannot
/// be looked at: a file there may open with no other key. The folder can be
/// taken out of the record by hand when it is gone for good.
#[test]
fn no_key_goes_while_a_folder_of_its_rotation_is_away() {
    let Some(rig) = Rig::new("no_key_goes_while_a_folder_of_its_rotation_is_away") else { return };
    let disk = rig.home.path().canonicalize().unwrap().join("disk");
    let away = rig.home.path().canonicalize().unwrap().join("ejected");
    let on_disk = rig.seal("../disk/u.env", "main", "U=1\n");
    rig.three_files();
    let rotate = ["keys", "rotate", "main", "--rekey", "../disk", "--rekey", "."];
    // Stopped with the disk's file sealed to the new pair, and the new identity lost.
    let seal = "/ks/keys/main-next/recipients.txt";
    assert_eq!(rig.run(&rotate, &rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "3")]).code, None);
    assert_eq!(rig.which(&on_disk), "main-next");
    fs::rename(&disk, &away).unwrap();
    assert_eq!(rig.run(&["rekey", ".", "--to", "main"], &[], &[]).code, Some(0));
    let refused = |name: &str, record: &str| {
        let out = rig.run(&["keys", "forget", name, "--yes"], &[], &[]);
        let why = format!("{} cannot be looked at now, and the rotation of \"main\" was given that folder or one above it: a file there may need key \"{name}\", so it is kept", disk.display());
        assert!(out.code == Some(1) && out.err.contains(&why), "{}", out.err);
        assert!(out.err.contains(&format!("take the folder out of `dirs` in {} first", rig.key_dir(name).join(record).display())), "{}", out.err);
        assert!(rig.key_dir(name).exists());
    };
    refused("main-next", "rotation.toml");
    fs::rename(&away, &disk).unwrap();
    let out = rig.run(&["keys", "forget", "main-next", "--yes"], &[], &[]);
    assert!(out.code == Some(1) && out.err.contains("1 file(s) named above still need key \"main-next\""), "{}", out.err);

    assert_eq!(rig.run(&rotate, &rig.pastes(), &[]).code, Some(0));
    fs::rename(&disk, &away).unwrap();
    refused("main-classic", "replaced.toml");
    let record = rig.key_dir("main-classic/replaced.toml");
    let text = fs::read_to_string(&record).unwrap();
    let line = format!("    \"{}\",\n", disk.display());
    assert!(text.contains(&line), "{text}");
    fs::write(&record, text.replace(&line, "")).unwrap();
    let out = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert!(out.code == Some(0) && out.out.contains("later with: ai-env keys restore main --rekey DIR)"), "{} {}", out.out, out.err);
}

/// The new pair goes while no place under the rotation's folders is unread: its
/// recovery identity may be lost, and nothing else opens what is there. The old
/// key's identity is one that was used, so for that key the place is only named.
#[test]
fn an_unreadable_folder_keeps_the_new_pair() {
    let Some(rig) = Rig::new("an_unreadable_folder_keeps_the_new_pair") else { return };
    let [a, b, c] = rig.three_files();
    let sub = c.parent().unwrap().to_path_buf();
    let seal = "/ks/keys/main-next/recipients.txt";
    assert_eq!(rig.run(&["keys", "rotate", "main", "--rekey", "."], &rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "3")]).code, None);
    assert!([&a, &b, &c].iter().any(|f| rig.which(f) == "main-next"), "stopped before a file went over");
    assert_eq!(rig.run(&["rekey", ".", "--to", "main"], &[], &[]).code, Some(0));
    let late = rig.seal("sub/late.env", "main-next", "L=1\n");
    let allow = |dir: &Path, mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    let forget = |name: &str| rig.run(&["keys", "forget", name, "--yes"], &[], &[]);
    let unseen = |place: &Path| format!("{} cannot be looked at now, and the rotation of \"main\" was given that folder or one above it", place.display());
    allow(&sub, 0o000);
    let out = forget("main-next");
    allow(&sub, 0o755);
    assert!(out.code == Some(1) && out.err.contains(&unseen(&sub)), "{}", out.err);
    assert!(rig.key_dir("main-next").exists() && rig.which(&late) == "main-next");
    // The folder given may be at another place by now, with a link in its own.
    let (proj, moved) = (rig.proj(), rig.home.path().canonicalize().unwrap().join("moved"));
    fs::rename(&proj, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &proj).unwrap();
    allow(&sub, 0o000);
    let out = forget("main-next");
    allow(&sub, 0o755);
    assert!(out.code == Some(1) && out.err.contains(&unseen(&sub)), "{}", out.err);
    fs::remove_file(&proj).unwrap();
    fs::rename(&moved, &proj).unwrap();
    // Nor while a file there does not read. A text about such files is none.
    let whole = fs::read_to_string(&late).unwrap();
    fs::write(&late, whole.replace("AI_ENV_DATA=", "AI_ENV_DATA=!")).unwrap();
    fs::write(rig.proj().join("README.md"), "AI_ENV=1\nAI_ENV_DATA=<base64 of the age file>\n").unwrap();
    let out = forget("main-next");
    assert!(out.code == Some(1) && out.err.contains(&unseen(&late)) && out.err.contains("not looked at: 1 place(s)"), "{}", out.err);
    fs::remove_file(&late).unwrap();
    // A place outside the folders, which only a link leads to, keeps no pair.
    let far = rig.home.path().canonicalize().unwrap().join("far");
    fs::create_dir_all(far.join("shut")).unwrap();
    let links = [(rig.proj().join("far"), far.clone()), (rig.proj().join("shut.env"), far.join("shut/x.env"))];
    for (link, to) in &links {
        std::os::unix::fs::symlink(to, link).unwrap();
    }
    allow(&far.join("shut"), 0o000);
    let out = forget("main-next");
    allow(&far.join("shut"), 0o755);
    assert!(out.code == Some(0) && out.err.contains("not looked at: 2 place(s)"), "{}", out.err);
    links.iter().for_each(|(link, _)| fs::remove_file(link).unwrap());

    assert_eq!(rig.rotate(&rig.pastes(), &[]).code, Some(0));
    allow(&sub, 0o000);
    let out = forget("main-classic");
    allow(&sub, 0o755);
    assert!(out.code == Some(0) && out.err.contains(&format!("not looked at: 1 place(s) that are missing, damaged or not readable, the first: {}", sub.display())), "{} {}", out.out, out.err);
}

/// A record of a rotation that does not parse, as after an edit by hand, stops
/// every command that depends on it and is named; the keys stay.
#[test]
fn a_damaged_record_stops_what_depends_on_it() {
    let Some(rig) = Rig::new("a_damaged_record_stops_what_depends_on_it") else { return };
    let [a, ..] = rig.three_files();
    let seal = "/ks/keys/main-next/recipients.txt";
    assert_eq!(rig.run(&["keys", "rotate", "main", "--rekey", "."], &rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "3")]).code, None);
    let stops = |record: &str, wrong: &[&str], commands: &[&[&str]]| {
        let path = rig.ks().join("keys").join(record);
        let whole = fs::read_to_string(&path).unwrap();
        let mut texts = vec![whole.replace("[", ""), whole.lines().filter(|l| l.starts_with("key")).collect::<String>(), String::new()];
        texts.extend(wrong.iter().map(|key| whole.replace("\"main\"", &format!("{key:?}"))));
        let (why, mend) = (path.display().to_string(), "mend it: key = \"main\", then run this again — nothing was changed");
        for text in texts {
            fs::write(&path, &text).unwrap();
            let before = rig.everything();
            for args in commands {
                let out = rig.run(args, &[&rig.old, "yes", &rig.new], &[]);
                assert!(out.code == Some(1) && out.err.contains(&why) && (out.err.contains(mend) || out.err.contains("key = \"main\" and dirs = [\"/one/folder\", \"/another\"]. Mend it, then run this again — nothing was changed")), "{text:?} {args:?}: {} {}", out.out, out.err);
                assert!(!out.err.contains("Paste ") && rig.everything() == before, "{args:?}");
            }
            let doctor = rig.run(&["doctor"], &[], &[]).out;
            assert_eq!(doctor.matches(&why).count(), 1, "{text:?}: {doctor}");
        }
        fs::write(&path, whole).unwrap();
    };
    stops("main-next/rotation.toml", &["NAME", "mian", "main-next", "work"], &[
        &["keys", "forget", "main-next", "--yes"],
        &["keys", "forget", "main", "--yes"],
        &["keys", "rotate", "main", "--rekey", "."],
        &["keys", "rotate", "main-next", "--rekey", "."],
        &["keys", "restore", "main-next", "--rekey", "."],
        &["rekey", ".", "--to", "main"],
    ]);
    assert_eq!(rig.rotate(&rig.pastes(), &[]).code, Some(0));
    stops("main-classic/replaced.toml", &["mian", "main-classic", "work"], &[
        &["keys", "forget", "main-classic", "--yes"],
        &["keys", "forget", "main", "--yes"],
        &["keys", "rotate", "main", "--rekey", "."],
        &["keys", "restore", "main", "--rekey", "."],
        &["rekey", ".", "--to", "main"],
    ]);
    assert_eq!(rig.which(&a), "main");
    // No folder is no damage.
    fs::write(rig.key_dir("main-classic/replaced.toml"), "key = \"main\"\ndirs = []\n").unwrap();
    let out = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
}

/// A key may have the name of a new pair without being one, and an old key can be
/// given another name: neither record is damaged.
#[test]
fn a_record_fits_a_key_with_such_a_name() {
    let Some(rig) = Rig::new("a_record_fits_a_key_with_such_a_name") else { return };
    let (old, recovery) = rig.identity("-pq=false");
    let tag = tag_recipient(&rig.enclave_key().1);
    rig.key("spare-next", &keystore_identity(&tag), &[&tag, &recovery]);
    let file = rig.seal("s.env", "spare-next", "S=1\n");
    let rotate = ["keys", "rotate", "spare-next", "--rekey", "."];
    let out = rig.run(&rotate, &[&old, &rig.new], &[("RIG_DO", "cancel"), ("RIG_AT", "/keys/spare-next/identity.txt")]);
    assert!(out.code == Some(3) && rig.key_dir("spare-next/rotation.toml").exists(), "{:?} {}", out.code, out.err);
    let out = rig.run(&rotate, &[], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert_eq!(rig.which(&file), "spare-next");

    let named = |from: &str, to: &str| fs::rename(rig.key_dir(from), rig.key_dir(to)).unwrap();
    named("spare-next-classic", "spare-old");
    assert!(!rig.run(&["doctor"], &[], &[]).out.contains("replaced.toml"));
    // A record of the pair's own name is one without its other key.
    let record = rig.key_dir("spare-next/rotation.toml");
    fs::copy(rig.key_dir("spare-old/replaced.toml"), &record).unwrap();
    let out = rig.run(&["keys", "forget", "spare-next", "--yes"], &[], &[]);
    let why = format!("{} names key \"spare-next\" itself, and the other key of that rotation, \"spare-next-classic\", is not here. If its folder was renamed, give it back its name; if it is gone for good, delete this record, then run this again", record.display());
    assert!(out.code == Some(1) && out.err.contains(&why), "{}", out.err);
    fs::remove_file(&record).unwrap();
    let out = rig.run(&["keys", "forget", "spare-old", "--yes"], &[], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
}

/// The folder of a key that files still need was renamed: the message names the
/// name it had, and no line that would make the record say that none needs it.
#[test]
fn a_renamed_key_folder_gets_its_name_back() {
    let Some(rig) = Rig::new("a_renamed_key_folder_gets_its_name_back") else { return };
    rig.three_files();
    let refused = |folder: &str, record: &str, had: &str| {
        fs::rename(rig.key_dir(had), rig.key_dir(folder)).unwrap();
        let out = rig.run(&["keys", "forget", folder, "--yes"], &[], &[]);
        let why = format!("{} names key \"main\", whose rotation has it in the folder {had}. If this folder was renamed, give it back that name, then run this again", rig.key_dir(folder).join(record).display());
        assert!(out.code == Some(1) && out.err.contains(&why) && !out.err.contains("key = "), "{}", out.err);
        fs::rename(rig.key_dir(folder), rig.key_dir(had)).unwrap();
    };
    let seal = "/ks/keys/main-next/recipients.txt";
    assert_eq!(rig.rotate(&rig.pastes(), &[("RIG_DO", "stop"), ("RIG_AT", seal), ("RIG_NTH", "3")]).code, None);
    refused("other", "rotation.toml", "main-next");
    refused("other-next", "rotation.toml", "main-next");
    assert_eq!(rig.rotate(&rig.pastes(), &[]).code, Some(0));
    refused("other-classic", "replaced.toml", "main-classic");
    rig.all_open("as before");
}

/// A run stopped while it deletes a key leaves no half of one, whose name could
/// be neither used nor given up.
#[test]
fn a_forgotten_key_goes_as_one() {
    let Some(rig) = Rig::new("a_forgotten_key_goes_as_one") else { return };
    let gone = rig.key_dir(".forgotten");
    fs::create_dir_all(gone.join("left")).unwrap();
    // Its folder cannot be emptied.
    let stuck = rig.key_dir("work/stuck");
    fs::create_dir(&stuck).unwrap();
    fs::write(stuck.join("file"), "").unwrap();
    fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();
    let out = rig.run(&["keys", "forget", "work", "--yes"], &[], &[]);
    fs::set_permissions(gone.join("work/stuck"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(out.code == Some(1) && out.err.contains(&format!("cannot delete {}: ", gone.display())), "{}", out.err);
    assert_eq!(rig.keys(), [".forgotten", "main"]);
    assert_eq!(rig.run(&["keys", "list"], &[], &[]).out.matches("work").count(), 0);
    let out = rig.run(&["keys", "forget", "main", "--yes"], &[], &[]);
    assert_eq!((out.code, rig.keys().len(), gone.exists()), (Some(0), 0, false), "{}", out.err);
}

/// A link to an encrypted file outside the folder given is named and left. It
/// stops no sweep before the files after it.
#[test]
fn a_sweep_leaves_a_link_to_another_folder() {
    let Some(rig) = Rig::new("a_sweep_leaves_a_link_to_another_folder") else { return };
    let paths = rig.three_files();
    let far = rig.seal("../far/f.env", "main", "F=1\n").canonicalize().unwrap();
    let link = rig.proj().join("aa.env");
    std::os::unix::fs::symlink(&far, &link).unwrap();
    let line = format!("skipping ./aa.env — a link to {}, outside the folder given: to re-encrypt it, give {}\n", far.display(), far.parent().unwrap().display());
    let texts = || paths.iter().chain([&far]).map(|p| fs::read_to_string(p).unwrap()).collect::<Vec<_>>();
    for args in [&["rekey", "."][..], &["keys", "restore", "main", "--rekey", "."]] {
        let before = texts();
        let out = rig.run(args, &[&rig.old], &[]);
        assert!(out.code == Some(0) && out.err.contains(&line), "{args:?}: {}", out.err);
        let same: Vec<bool> = texts().iter().zip(&before).map(|(now, then)| now == then).collect();
        assert_eq!(same, [false, false, false, true], "{args:?}");
        assert!(link.is_symlink());
    }
    rig.all_open("sealed again");
    // No identity was tried on it, so none is called a wrong one.
    fs::create_dir(rig.proj().join("links")).unwrap();
    fs::rename(&link, rig.proj().join("links/aa.env")).unwrap();
    let out = rig.run(&["keys", "restore", "main", "--rekey", "links"], &[&rig.old], &[]);
    let last = "re-encrypted 0 file(s) to key \"main\" (0 skipped, 0 failed)\n1 link(s) named above lead to files in other folders: give those folders to this command for them\n";
    assert!(out.code == Some(0) && out.out.ends_with(last), "{} {}", out.out, out.err);
}

/// A sweep of a folder that is not there is refused, and nothing is changed.
#[test]
fn a_sweep_needs_a_folder() {
    let Some(rig) = Rig::new("a_sweep_needs_a_folder") else { return };
    rig.three_files();
    let recipient = rig.identity("-pq=false").1;
    let before = rig.everything();
    for (args, dir) in [
        (&["rekey", "missing"][..], "missing"),
        (&["rekey", "a.env"], "a.env"),
        (&["keys", "add-recipient", "main", &recipient, "--rekey", "missing"], "missing"),
    ] {
        let out = rig.run(args, &[], &[]);
        assert!(out.code == Some(1) && out.err.contains(&format!("{dir}: not a readable directory")), "{args:?}: {:?} {}", out.code, out.err);
    }
    assert!(rig.everything() == before);
}

/// With `main` gone after its rotation, what is said of the old key begins with
/// making `main` again: no other command would work.
#[test]
fn a_forgotten_new_pair_is_made_again_first() {
    let Some(rig) = Rig::new("a_forgotten_new_pair_is_made_again_first") else { return };
    rig.three_files();
    let late = rig.seal("../late/late.env", "main", "L=1\n");
    let args = ["keys", "rotate", "main", "--rekey", ".", "--rekey", "../late"];
    assert_eq!(rig.run(&args, &rig.pastes(), &[]).code, Some(0));
    rig.seal("../late/late.env", "main-classic", "L=1\n");
    assert_eq!(rig.run(&["keys", "forget", "main", "--yes"], &[], &[]).code, Some(0));
    let first = "Make key \"main\" again first, with its NEW recovery identity: ai-env keys restore main";
    let out = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert!(out.code == Some(1) && out.err.contains(&format!("{first}. Take the files over with ai-env rekey DIR --to main")), "{}", out.err);
    for args in [&["rekey", "../late", "--to", "main"][..], &args] {
        let out = rig.run(args, &[], &[]);
        assert!(out.code == Some(4) && out.err.contains(&format!("key \"main\" is not here any more, only the key it replaced, \"main-classic\". {first}")), "{args:?}: {:?} {}", out.code, out.err);
    }
    let doctor = rig.run(&["doctor"], &[], &[]).out;
    assert!(doctor.contains("<- make main again with its NEW recovery identity (ai-env keys restore main), take its last files over"), "{doctor}");

    let out = rig.run(&["keys", "restore", "main", "--rekey", "."], &[&rig.new], &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert_eq!(rig.run(&["rekey", "../late", "--to", "main"], &[], &[]).code, Some(0));
    assert_eq!(rig.which(&late), "main");
    rig.all_open("made again");
}

/// However deep a file of the key lies, a rotation takes it over; a link that
/// leads back up does not stop the walk.
#[test]
fn a_rotation_finds_files_at_any_depth() {
    let Some(rig) = Rig::new("a_rotation_finds_files_at_any_depth") else { return };
    rig.three_files();
    let deep = (0..21).map(|n| format!("d{n}/")).collect::<String>();
    let deep = rig.seal(&format!("{deep}deep.env"), "main", "D=1\n");
    let linked = [("d0/up", rig.proj()), ("d0/d1/d2/d3/d4/d5/d6/d7/d8/d9/up", rig.proj().join("d0/d1")), ("0.env", rig.proj().join("a.env")), ("nowhere", rig.proj().join("gone"))];
    for (link, to) in linked {
        std::os::unix::fs::symlink(to, rig.proj().join(link)).unwrap();
    }
    let out = rig.rotate(&rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert!(out.out.contains("4 file(s) of key \"main\": 4 to re-encrypt, 0 skipped") && !out.out.contains("not looked at"), "{}", out.out);
    assert_eq!(rig.which(&deep), "main");
    assert_eq!(rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]).code, Some(0));

    // `rekey` and the sweep walk alike, each file once: seen again through a
    // link it would look changed by somebody else.
    for (args, paste) in [(&["rekey", "."][..], None), (&["keys", "restore", "main", "--rekey", "."], Some(rig.new.as_str()))] {
        rig.forget_log();
        let out = rig.run(args, paste.as_slice(), &[]);
        assert_eq!(out.code, Some(0), "{args:?}: {}", out.err);
        assert!(out.err.matches("re-encrypted ./").count() == 4 && out.err.contains("deep.env"), "{args:?}: {}", out.err);
    }
    rig.all_open("after both");
    assert!(rig.proj().join("0.env").is_symlink(), "a link to a file of the folder stays one");
    // A place that cannot be read is named.
    let sub = rig.proj().join("sub");
    let allow = |mode| fs::set_permissions(&sub, fs::Permissions::from_mode(mode)).unwrap();
    allow(0o000);
    let out = rig.run(&["rekey", "."], &[], &[]);
    allow(0o755);
    assert!(out.code == Some(0) && out.err.contains("not looked at: 1 place(s) that are missing, damaged or not readable, the first: ./sub\n"), "{}", out.err);
}

/// A file sealed to an enclave key `main` had before is no key's here: the
/// report counts it and names what opens it, which then takes it over.
#[test]
fn files_of_an_earlier_enclave_key_are_in_the_report() {
    let Some(rig) = Rig::new("files_of_an_earlier_enclave_key_are_in_the_report") else { return };
    let [a, b, _] = rig.three_files();
    // `main` was restored once: its files are sealed to the enclave key before.
    let tag = tag_recipient(&rig.enclave_key().1);
    let recovery = rig.main_recovery();
    rig.key("main", &keystore_identity(&tag), &[&tag, &recovery]);
    fs::remove_file(&b).unwrap();
    let b = rig.seal("b.env", "main", &plain("b.env"));
    let out = rig.rotate(&rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert!(out.out.contains(&format!("{}  (no key of this Mac: stays as it is)", a.display())), "{}", out.out);
    let way = "2 file(s) there open with no key of this Mac. One that \"main\" had before (sealed to an earlier enclave key) opens with the recovery identity it has now or with its OLD one: ai-env keys restore main --rekey DIR takes either";
    assert!(out.out.contains(way), "{}", out.out);
    assert_eq!(rig.run(&["show", a.to_str().unwrap()], &[], &[]).code, Some(4));
    let out = rig.run(&["keys", "restore", "main", "--rekey", "."], &[&rig.old], &[]);
    assert!(out.code == Some(0) && out.out.contains("re-encrypted 2 file(s)"), "{} {}", out.out, out.err);
    assert_eq!(rig.whose(&[a, b]), ["main", "main"]);
    rig.all_open("taken over");
    assert!(!rig.rotate(&[], &[]).out.contains("open with no key"));
}

/// `rekey` and the sweep of `keys restore` write a file only as they listed it:
/// one that was saved meanwhile stays, is named, and the others go on. What is
/// around the payload and the permissions are the user's.
#[test]
fn a_file_saved_meanwhile_is_not_overwritten() {
    for sweep in [false, true] {
        let Some(rig) = Rig::new("a_file_saved_meanwhile_is_not_overwritten") else { return };
        let [a, b, c] = rig.three_files();
        fs::write(&a, format!("# our staging values\n{}", fs::read_to_string(&a).unwrap())).unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o644)).unwrap();
        let before = [&a, &b, &c].map(|f| fs::read_to_string(f).unwrap());
        // While `a.env` is sealed, an editor saves `b.env`; `c.env` while it is sealed itself.
        for (nth, edited) in [(1, &b), (3, &c)] {
            let args: &[&str] = if sweep { &["keys", "restore", "main", "--rekey", "."] } else { &["rekey", "."] };
            // The first seal of the sweep is its drill's.
            let nth = if sweep { nth + 1 } else { nth }.to_string();
            let envs = [("RIG_DO", "edit"), ("RIG_AT", "age -e"), ("RIG_NTH", nth.as_str()), ("RIG_FILE", edited.to_str().unwrap())];
            let listed = fs::read_to_string(edited).unwrap();
            rig.forget_log();
            let out = rig.run(args, &[&rig.old], &envs);
            assert_eq!(out.code, Some(1), "{sweep}: {} {}", out.out, out.err);
            let name = edited.strip_prefix(rig.proj()).unwrap().display().to_string();
            assert!(out.err.contains(&format!("FAILED ./{name} — it was changed since it was listed, so it is left as it is")), "{sweep}: {}", out.err);
            assert!(out.err.contains("1 file(s) ") && out.err.matches("re-encrypted ./").count() == 2, "{sweep}: {}", out.err);
            // A file seen to be changed already costs no Touch ID.
            assert_eq!(rig.touches(), if sweep { 0 } else if edited == &b { 2 } else { 3 }, "{name}");
            let now = fs::read_to_string(edited).unwrap();
            assert!(now.starts_with(&listed) && now[listed.len()..].lines().all(|l| l == "# edited"), "{sweep}: {name} as it was saved");
        }
        let after = [&a, &b, &c].map(|f| fs::read_to_string(f).unwrap());
        assert!(after[0] != before[0] && around(&after[0]) == around(&before[0]) && mode(&a) == 0o644, "{sweep}");
        assert!(!after[1].starts_with(&before[1]) && after[1].ends_with("# edited\n"), "{sweep}: sealed in the second run, the edit kept");
        rig.all_open("after both");
    }
}

/// The folder of the `.ai-env.toml` that applies is looked at too: what is of
/// the key and not under a `--rekey` is said before the rotation, listed after
/// it, and keeps the old key. The home folder is not walked for one.
#[test]
fn files_outside_the_folders_given_are_named() {
    let Some(rig) = Rig::new("files_outside_the_folders_given_are_named") else { return };
    rig.three_files();
    let outside = rig.seal("deploy/d.env", "main", "D=1\n");
    let linked = rig.seal("sub/linked/real.env", "main", "L=1\n");
    fs::rename(linked.parent().unwrap(), rig.home.path().join("elsewhere")).unwrap();
    let linked = rig.proj().join("sub/link.env");
    std::os::unix::fs::symlink(rig.home.path().join("elsewhere/real.env"), &linked).unwrap();
    fs::write(rig.proj().join(".ai-env.toml"), "default_key = \"main\"\n").unwrap();
    let out = rig.run(&["keys", "rotate", "main", "--rekey", "sub"], &rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert!(out.out.contains(&format!("NOT under the folders given, and of key \"main\" too: {} (to take it along: --rekey {})", outside.display(), outside.parent().unwrap().display())), "{}", out.out);
    assert!(out.out.contains(&format!("{} — not re-encrypted yet", outside.display())), "{}", out.out);
    assert!(out.out.contains(&format!("{}  (key \"main\") — SKIPPED: a link to ", linked.display())), "{}", out.out);
    assert!(out.out.contains(&format!("outside the folders given: to take it over, give this one too: {}", rig.home.path().canonicalize().unwrap().join("elsewhere").display())), "{}", out.out);
    let kept = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert!(kept.code == Some(1) && kept.err.contains("4 file(s) named above still need key \"main-classic\""), "{}", kept.err);

    fs::rename(rig.proj().join(".ai-env.toml"), rig.home.path().join(".ai-env.toml")).unwrap();
    let kept = rig.run(&["keys", "forget", "main-classic", "--yes"], &[], &[]);
    assert!(kept.err.contains("1 file(s) named above still need key"), "the link alone: {}", kept.err);
}

/// The bridge opens its credentials by the key's name, so a rotation that
/// leaves them out is refused; copies of one file stay copies.
#[cfg(feature = "bridge")]
#[test]
fn the_bridges_credentials_have_to_come_along() {
    let Some(rig) = Rig::new("the_bridges_credentials_have_to_come_along") else { return };
    rig.three_files();
    let dir = rig.home.path().canonicalize().unwrap().join(".config/ai-env/bridge/credentials");
    let token = rig.seal("../.config/ai-env/bridge/credentials/token.env", "main", "T=1\n");
    let copy = dir.join("copy.env");
    fs::copy(&token, &copy).unwrap();
    let before = rig.everything();
    let out = rig.rotate(&rig.pastes(), &[]);
    assert_eq!(out.code, Some(1), "{}", out.out);
    let both = format!("Run: ai-env keys rotate main --rekey {} --rekey {}", rig.proj().display(), dir.display());
    assert!(out.err.contains("is one of the bridge's credentials") && out.err.contains(&both) && !out.err.contains("Paste "), "{}", out.err);
    assert!(rig.everything() == before);

    let out = rig.run(&["keys", "rotate", "main", "--rekey", ".", "--rekey", dir.to_str().unwrap()], &rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert_eq!(rig.whose(&[token.clone(), copy.clone()]), ["main", "main"]);
    assert!(fs::read(&token).unwrap() == fs::read(&copy).unwrap(), "still the same file");
}

/// The bridge's credentials go last, and all of them or none; while one is
/// sealed to the old key that key keeps its name, so the bridge opens them all.
#[cfg(feature = "bridge")]
#[test]
fn the_bridges_credentials_go_over_together() {
    let seal = "/ks/keys/main-next/recipients.txt";
    // Three files, two credentials: the fifth sealing is the second one's.
    for (what, nth) in [("fail", "5"), ("edit", "5")] {
        let Some(rig) = Rig::new("the_bridges_credentials_go_over_together") else { return };
        let paths = rig.three_files();
        let [token, more] = ["token.env", "work.env"].map(|name| rig.seal(&format!("../.config/ai-env/bridge/credentials/{name}"), "main", &format!("T={name}\n")));
        let dir = token.parent().unwrap().to_str().unwrap();
        let before = [&token, &more].map(|f| fs::read_to_string(f).unwrap());
        let args = ["keys", "rotate", "main", "--rekey", dir, "--rekey", "."];
        // An edit of the first one while the second is sealed is seen at its rename.
        let out = rig.run(&args, &rig.pastes(), &[("RIG_DO", what), ("RIG_AT", seal), ("RIG_NTH", nth), ("RIG_FILE", token.to_str().unwrap())]);
        assert_eq!(out.code, Some(1), "{what}: {} {}", out.out, out.err);
        assert_eq!((rig.keys(), rig.whose(&paths)), (vec!["main".to_string(), "main-next".into(), "work".into()], vec!["main-next".to_string(); 3]), "{what}");
        assert_eq!(rig.whose(&[token.clone(), more.clone()]), ["main", "main"], "{what}: none went over");
        let edited = if what == "edit" { "# edited\n" } else { "" };
        assert!(fs::read_to_string(&token).unwrap() == format!("{}{edited}", before[0]) && fs::read_to_string(&more).unwrap() == before[1], "{what}");
        assert!(out.err.contains("the bridge's credentials go over together, and another one failed"), "{what}: {}", out.err);
        // Named is the one that failed, not the one that waited for it.
        let (failed, why) = if what == "edit" { (&token, "it was changed while it was re-encrypted") } else { (&more, "") };
        let kept = format!("{} is still sealed to the old key ({why}", failed.canonicalize().unwrap().display());
        assert!(out.err.contains(&kept) && out.err.contains("), and the bridge opens its credentials with key \"main\" by name: so \"main\" stays the old key, and every file opens as before. Fix the cause (one that is not used can be deleted)") && out.err.contains(KEEP), "{what}: {}", out.err);
        rig.all_open(what);
        if what == "fail" {
            // One went over before, as after a kill between two of them: that is said.
            let text = fs::read_to_string(&token).unwrap();
            rig.seal("../.config/ai-env/bridge/credentials/token.env", "main-next", "T=token.env\n");
            let out = rig.run(&args, &rig.pastes(), &[("RIG_DO", what), ("RIG_AT", seal), ("RIG_NTH", "2")]);
            assert!(out.code == Some(1) && out.err.contains(&kept) && out.err.contains("stays the old key, but 1 of them, sealed to the new pair already, the bridge does not open before the rotation is done"), "{}", out.err);
            fs::write(&token, text).unwrap();
        }

        let out = rig.run(&args, &rig.pastes(), &[]);
        assert_eq!(out.code, Some(0), "{what}: {}", out.err);
        rig.is_done();
        assert_eq!(rig.whose(&[token, more]), ["main", "main"], "{what}");
    }
}

/// A credential that could not be renamed takes back those that were.
#[cfg(feature = "bridge")]
#[test]
fn a_credential_that_cannot_be_written_takes_the_others_back() {
    let Some(rig) = Rig::new("a_credential_that_cannot_be_written_takes_the_others_back") else { return };
    let [first, second] = ["a/token.env", "b/token.env"].map(|name| rig.seal(&format!("../.config/ai-env/bridge/credentials/{name}"), "main", &format!("T={name}\n")));
    let dir = first.parent().unwrap().parent().unwrap().to_str().unwrap();
    let before = [&first, &second].map(|f| fs::read(f).unwrap());
    let allow = |mode| fs::set_permissions(second.parent().unwrap(), fs::Permissions::from_mode(mode)).unwrap();
    allow(0o500);
    let args = ["keys", "rotate", "main", "--rekey", dir];
    let out = rig.run(&args, &rig.pastes(), &[]);
    allow(0o700);
    assert_eq!(out.code, Some(1), "{} {}", out.out, out.err);
    assert!(out.err.contains("Permission denied") && !out.err.contains("could not be put back"), "{}", out.err);
    assert!([&first, &second].map(|f| fs::read(f).unwrap()) == before, "byte for byte");
    assert_eq!(rig.keys(), ["main", "main-next", "work"]);
    let out = rig.run(&args, &rig.pastes(), &[]);
    assert_eq!(out.code, Some(0), "{}", out.err);
    assert_eq!(rig.whose(&[first, second]), ["main", "main"]);
}

/// What the other commands say of the keys of a rotation that is done: the old
/// key is no key to rotate, and sealing with it names the way out.
#[test]
fn the_old_key_is_named_as_what_it_is() {
    let Some(rig) = Rig::new("the_old_key_is_named_as_what_it_is") else { return };
    rig.three_files();
    // An access control nobody knows is not taken over without a word.
    let meta = rig.key_dir("main/meta.toml");
    fs::write(&meta, fs::read_to_string(&meta).unwrap().replace("any-biometry", "unknown")).unwrap();
    let out = rig.rotate(&rig.pastes(), &[]);
    assert!(out.code == Some(0) && out.out.contains("The access control of the old key is not known (its meta.toml does not tell): the new one gets any-biometry-or-passcode."), "{} {}", out.out, out.err);
    assert!(fs::read_to_string(&meta).unwrap().contains("access_control = \"any-biometry-or-passcode\""));
    let doctor = rig.run(&["doctor"], &[], &[]).out;
    assert!(doctor.contains("[!! ] key main-classic is the classic key that main replaced (keep its recovery identity: it opens every copy sealed to it)  <- take its last files over (ai-env rekey DIR --to main), then ai-env keys forget main-classic --yes\n"), "{doctor}");
    assert!(!doctor.contains("is classic: ") && !doctor.contains("not finished"), "{doctor}");
    let out = rig.run(&["keys", "rotate", "main-classic", "--rekey", "."], &[], &[]);
    assert!(out.code == Some(1) && out.err.contains("\"main-classic\" is the old key of \"main\""), "{}", out.err);
    fs::write(rig.proj().join("late.env"), "L=1\n").unwrap();
    let out = rig.run(&["encrypt", "-k", "main-classic", "late.env"], &[], &[]);
    assert!(out.code == Some(0) && out.err.contains("— ai-env rekey DIR --to main takes them over"), "{}", out.err);
}
