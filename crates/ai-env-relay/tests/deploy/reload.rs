//! The reload unit, infra/relay/reload.py, under the Mac's `/usr/bin/python3 -I` in a planted server ([`World`]): its aws is a
//! Parameter Store and a bucket in files ([`AWS`]), its systemctl and swapon log what they are asked. The list documents are
//! placeholders, every TLS pair is random bytes in PEM blocks, made when a test asks for it. macOS only, as `boot.rs`.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::{json, Value};

use super::boot::{executable, repo, BUCKET, REGION};

/// The label of the TLS pair's key block (PKCS#8).
const KEY_LABEL: &str = "PRIVATE KEY";

fn text(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())).permissions().mode() & 0o777
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes))
}

fn program() -> PathBuf {
    repo().join("infra/relay/reload.py")
}

fn out(cmd: &mut Command) -> Output {
    cmd.stdin(Stdio::null()).output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The aws that the reload unit runs (`AI_ENV_RELAY_AWS`): logs its arguments; a parameter is a file under `$W/ssm`, an object
/// one under `$W/s3/<bucket>`. `FAIL_OP` is the operation that AWS refuses.
const AWS: &str = r#"#!/usr/bin/python3 -I
import json, os, shutil, sys
w, args = os.environ["W"], sys.argv[1:]
with open(w + "/aws.log", "a") as f:
    f.write(" ".join(args) + "\n")
def refuse(why):
    print("\nAn error occurred (%s) when calling the operation" % why, file=sys.stderr)
    sys.exit(254)
if os.environ.get("FAIL_OP") == " ".join(args[:2]):
    refuse("AccessDeniedException")
if args[:2] == ["ssm", "get-parameters"]:
    names = args[args.index("--names") + 1:args.index("--with-decryption")]
    found = [n for n in names if os.path.exists(w + "/ssm" + n)]
    print(json.dumps({"Parameters": [{"Name": n, "Value": open(w + "/ssm" + n, newline="").read()} for n in found], "InvalidParameters": [n for n in names if n not in found]}))
elif args[:2] == ["s3api", "get-object"]:
    path = "%s/s3/%s/%s" % (w, args[args.index("--bucket") + 1], args[args.index("--key") + 1])
    if not os.path.exists(path):
        refuse("NoSuchKey")
    shutil.copyfile(path, args[-1])
    print("{}")
else:
    refuse("UnknownOperation")
"#;

/// The one `get-parameters` of every run (I-R30), as the stand-in logs it.
fn get_parameters() -> String {
    format!("ssm get-parameters --names /ai-env/relay/binary /ai-env/relay/workers /ai-env/relay/grants /ai-env/relay/token-signers /ai-env/relay/agent-key /ai-env/relay/agent-revoked /ai-env/relay/access /ai-env/relay/tls --with-decryption --region {REGION} --endpoint-url https://ssm.{REGION}.api.aws --output json")
}

/// The parameters published into live/, and their files.
const PUBLISHED: [(&str, &str); 7] = [
    ("workers", "workers.json"),
    ("grants", "grants.json"),
    ("token-signers", "token-signers.json"),
    ("agent-key", "agent-key.json"),
    ("agent-revoked", "agent-revoked.json"),
    ("access", "access.json"),
    ("tls", "tls.pem"),
];

/// Everything live/ may ever hold.
const LIVE: [&str; 8] = ["access.json", "agent-key.json", "agent-revoked.json", "fetched", "grants.json", "tls.pem", "token-signers.json", "workers.json"];

/// The binaries the parameter names in turn (any bytes: the unit only hashes them).
const V1: &[u8] = b"ai-env-relay test binary, version one\n";
const V2: &[u8] = b"ai-env-relay test binary, version two\n";
const V3: &[u8] = b"ai-env-relay test binary, version three\n";

/// A list document as I-R77 has the tests write them: a low-entropy placeholder, `n` telling them apart.
fn placeholder(n: u32) -> String {
    format!("{{\"placeholder\":\"0199a1b2-0000-7000-8000-{n:012}\"}}")
}

/// An access list (R-143) of one placeholder chat and these grants: the reload publishes any JSON, the relay judges it.
fn access(grants: &[&str]) -> String {
    json!([{"chat": "0199a1b2-0000-7000-8000-0000000012a3", "grants": grants, "not_after": "2099-12-31T23:59:59Z"}]).to_string()
}

/// /proc/swaps's first line.
const SWAPS_HEADER: &str = "Filename                                Type            Size            Used            Priority\n";

/// A PEM block of random bytes, its body one base64 line.
fn random_pem(label: &str) -> String {
    let mut bytes = [0u8; 48];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// A `tls` value as I-R31 wants it: a certificate block, then one PKCS#8 key block. Another pair at each call.
fn tls_pair() -> String {
    format!("{}{}", random_pem("CERTIFICATE"), random_pem(KEY_LABEL))
}

fn binary_name(sha16: &str) -> String {
    format!("ai-env-relay-{sha16}")
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// `body` after infra/relay/reload.py is loaded as the module `m` (`/usr/bin/python3 -I -B -c`: imported, never run, so
/// nothing is fetched or written but what `body` writes, and no bytecode lands in infra/relay), in `dir`, with `args`
/// after reload.py's path in `sys.argv`; its stdout.
fn reload_module(dir: &Path, body: &str, args: &[&str]) -> String {
    let prelude = "import importlib.util, json, os, sys\n\
        spec = importlib.util.spec_from_file_location('ai_env_relay_reload', sys.argv[1])\n\
        m = importlib.util.module_from_spec(spec)\n\
        spec.loader.exec_module(m)\n";
    let mut cmd = Command::new("/usr/bin/python3");
    cmd.args(["-I", "-B", "-c"]).arg(format!("{prelude}{body}")).arg(program()).args(args).current_dir(dir).env("PATH", "/usr/bin:/bin");
    let o = out(&mut cmd);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!program().with_file_name("__pycache__").exists(), "bytecode written into infra/relay");
    String::from_utf8(o.stdout).unwrap()
}

/// The systemctl the reload unit runs (`AI_ENV_RELAY_SYSTEMCTL`): logs `$*`; `restart` records what `current` points at;
/// `is-active` answers `FAKE_SYSTEMCTL_INITIAL` (default inactive) before any restart, then `active` (exit 0) when
/// `FAKE_SYSTEMCTL_GOOD` lists the recorded binary, else `failed` (exit 3).
const SYSTEMCTL: &str = r#"#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_SYSTEMCTL_LOG"
case "$1" in
  restart) readlink "$AI_ENV_RELAY_ROOT/usr/local/libexec/ai-env-relay/current" > "$FAKE_SYSTEMCTL_STATE" || : > "$FAKE_SYSTEMCTL_STATE" ;;
  is-active)
    if [ -f "$FAKE_SYSTEMCTL_STATE" ]; then
      ran=$(cat "$FAKE_SYSTEMCTL_STATE"); word=failed
      for good in ${FAKE_SYSTEMCTL_GOOD:-}; do test "$good" = "$ran" && word=active; done
    else
      word=${FAKE_SYSTEMCTL_INITIAL:-inactive}
    fi
    echo "$word"
    test "$word" = active || exit 3 ;;
esac
exit 0
"#;

/// The swapon the reload unit runs (`AI_ENV_RELAY_SWAPON`): logs `$*`; turns the file on in the planted /proc/swaps,
/// unless `FAKE_SWAPON_FAIL`.
const SWAPON: &str = r#"#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_SWAPON_LOG"
if [ -n "${FAKE_SWAPON_FAIL:-}" ]; then
  echo "swapon: $1: swapon failed: Invalid argument" >&2
  exit 1
fi
printf '%s file 524284 0 -2\n' "$1" >> "$AI_ENV_RELAY_ROOT/proc/swaps"
"#;

/// How [`World::run`] runs reload.py: as its unit does (`/usr/bin/python3 -I`, then `sys.exit(main())`), with
/// `os.statvfs` a stub that answers for `/` alone, `argv[2]` percent of it used (R-95: no run reads the Mac's own disk).
const STATVFS_STUB: &str = "import os, runpy, sys, types\n\
    used = int(sys.argv[2])\n\
    stub = types.SimpleNamespace(f_blocks=100, f_bfree=100 - used, f_bavail=100 - used)\n\
    os.statvfs = lambda path: stub if path == '/' else 1 / 0\n\
    sys.argv = sys.argv[1:2]\n\
    runpy.run_path(sys.argv[0], run_name='__main__')\n";

/// A relay instance as its reload unit sees it: the §I-infra.3.3 tree under `root/` (AI_ENV_RELAY_ROOT), the fake
/// aws's Parameter Store (`ssm/`) and bucket (`s3/`), the systemctl fake's log and state, and every value written.
struct World {
    t: tempfile::TempDir,
    /// `FAKE_SYSTEMCTL_GOOD`: the binaries (`ai-env-relay-<sha16>`) that come up.
    good: String,
    /// Every parameter value written so far, none of which may reach a log line (I-T21).
    values: Vec<String>,
    /// The root volume's percent used, as the runs' `statvfs` stub answers it ([`STATVFS_STUB`]; 50 unless set).
    disk: u32,
}

/// One run of the reload unit.
struct Ran {
    code: i32,
    /// Its one line (stderr, the journal's).
    line: String,
    /// This run's systemctl, aws and swapon calls.
    systemctl: Vec<String>,
    aws: Vec<String>,
    swapon: Vec<String>,
    /// Unix seconds before and after it.
    from: u64,
    to: u64,
}

impl World {
    fn new() -> World {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        for d in ["etc/ai-env-relay", "usr/local/libexec/ai-env-relay", "var/lib/ai-env-relay/live", "var/lib/ai-env-relay/stage", "var/log/ai-env-relay/requests"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("etc/ai-env-relay/reload.env"), "PARAM_PREFIX=/ai-env/relay\nREGION=eu-central-1\n").unwrap();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::write(root.join("proc/swaps"), format!("{SWAPS_HEADER}{}/swapfile file 524284 0 -2\n", root.display())).unwrap();
        std::fs::create_dir_all(t.path().join("bin")).unwrap();
        executable(&t.path().join("bin/aws"), AWS);
        executable(&t.path().join("bin/systemctl"), SYSTEMCTL);
        executable(&t.path().join("bin/swapon"), SWAPON);
        World { t, good: String::new(), values: vec![], disk: 50 }
    }

    fn root(&self) -> PathBuf {
        self.t.path().join("root")
    }

    fn live(&self, file: &str) -> PathBuf {
        self.root().join("var/lib/ai-env-relay/live").join(file)
    }

    fn libexec(&self, file: &str) -> PathBuf {
        self.root().join("usr/local/libexec/ai-env-relay").join(file)
    }

    /// What `current` points at ("" when nothing).
    fn current(&self) -> String {
        std::fs::read_link(self.libexec("current")).map(|p| p.display().to_string()).unwrap_or_default()
    }

    /// What `previous` records.
    fn previous(&self) -> String {
        text(&self.root().join("var/lib/ai-env-relay/previous"))
    }

    fn parameter(&self, p: &str) -> PathBuf {
        self.t.path().join("ssm/ai-env/relay").join(p)
    }

    /// `/ai-env/relay/<p>` of the fake Parameter Store holds `value`.
    fn set(&mut self, p: &str, value: &str) {
        std::fs::create_dir_all(self.parameter(p).parent().unwrap()).unwrap();
        std::fs::write(self.parameter(p), value).unwrap();
        self.values.push(value.to_string());
    }

    fn delete(&self, p: &str) {
        std::fs::remove_file(self.parameter(p)).unwrap();
    }

    fn value(&self, p: &str) -> String {
        text(&self.parameter(p))
    }

    fn object(&self, key: &str) -> PathBuf {
        self.t.path().join("s3").join(BUCKET).join(key)
    }

    /// `bytes` as the bucket's object under its hash-keyed key, and the parameter `binary` naming it; its sha16.
    fn binary(&mut self, bytes: &[u8]) -> String {
        let sha = sha256(bytes);
        let key = format!("relay/ai-env-relay-{}", &sha[..16]);
        std::fs::create_dir_all(self.object(&key).parent().unwrap()).unwrap();
        std::fs::write(self.object(&key), bytes).unwrap();
        self.set("binary", &json!({"bucket": BUCKET, "key": key, "sha256": sha, "version": "0.12.0"}).to_string());
        sha[..16].to_string()
    }

    /// The six lists, the TLS pair and V1 in the bucket, V1 the binary that comes up; V1's sha16.
    fn complete(&mut self) -> String {
        for (p, n) in [("workers", 1), ("grants", 2), ("token-signers", 3), ("agent-key", 5), ("agent-revoked", 6)] {
            self.set(p, &placeholder(n));
        }
        self.set("access", &access(&["g-a"]));
        self.set("tls", &tls_pair());
        let v1 = self.binary(V1);
        self.good = binary_name(&v1);
        v1
    }

    /// live/'s files, each with its bytes and inode (a write is a new file renamed over the old one).
    fn snapshot(&self) -> BTreeMap<String, (Vec<u8>, u64)> {
        std::fs::read_dir(self.live(""))
            .unwrap()
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().to_string(), (std::fs::read(e.path()).unwrap(), e.metadata().unwrap().ino())))
            .collect()
    }

    /// One run of reload.py as its unit runs it (reload.env's two names in its environment; [`STATVFS_STUB`]), the
    /// test knobs set; then I-T21's check of its line and the whole reload.log.
    fn run(&mut self, envs: &[(&str, &str)]) -> Ran {
        let t = self.t.path();
        let (systemctl_log, aws_log, swapon_log) = (t.join("systemctl.log"), t.join("aws.log"), t.join("swapon.log"));
        let lines = |p: &Path| -> Vec<String> { text(p).lines().map(str::to_string).collect() };
        let (systemctl_before, aws_before, swapon_before) = (lines(&systemctl_log).len(), lines(&aws_log).len(), lines(&swapon_log).len());
        let from = now();
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.env_clear();
        cmd.args(["-I", "-B", "-c", STATVFS_STUB])
            .arg(program())
            .arg(self.disk.to_string())
            .env("PATH", "/usr/bin:/bin")
            .env("PARAM_PREFIX", "/ai-env/relay")
            .env("REGION", "eu-central-1")
            .env("AI_ENV_RELAY_ROOT", self.root())
            .env("AI_ENV_RELAY_AWS", t.join("bin/aws"))
            .env("AI_ENV_RELAY_SYSTEMCTL", t.join("bin/systemctl"))
            .env("AI_ENV_RELAY_SWAPON", t.join("bin/swapon"))
            .env("AI_ENV_RELAY_WAIT_S", "2")
            .env("FAKE_SWAPON_LOG", &swapon_log)
            .env("W", t)
            .env("FAKE_SYSTEMCTL_LOG", &systemctl_log)
            .env("FAKE_SYSTEMCTL_STATE", t.join("systemctl.state"))
            .env("FAKE_SYSTEMCTL_GOOD", &self.good)
            .envs(envs.iter().copied());
        let o = out(&mut cmd);
        let to = now();
        let line = stderr(&o);
        assert!(o.stdout.is_empty(), "the unit writes its one line to stderr: {line}");
        assert_eq!(line.lines().count(), 1, "one line per run: {line}");
        self.never_logged(&line);
        assert!(std::fs::read_dir(self.live("")).unwrap().flatten().all(|e| LIVE.contains(&e.file_name().to_string_lossy().as_ref())), "live/ holds only its eight files");
        Ran {
            code: o.status.code().unwrap_or(-1),
            line: line.trim_end().to_string(),
            systemctl: lines(&systemctl_log)[systemctl_before..].to_vec(),
            aws: lines(&aws_log)[aws_before..].to_vec(),
            swapon: lines(&swapon_log)[swapon_before..].to_vec(),
            from,
            to,
        }
    }

    /// I-T21: neither a run's line nor reload.log holds a parameter's value, a placeholder's chat, any piece of a pair's
    /// bodies, a PEM marker or a hash of a `tls` value.
    fn never_logged(&self, line: &str) {
        let log = text(&self.root().join("var/log/ai-env-relay/reload.log"));
        let mut words: Vec<String> = ["0199a1b2-0000-7000-8000", "BEGIN", KEY_LABEL].map(String::from).to_vec();
        for v in self.values.iter().filter(|v| v.len() >= 8) {
            words.push(v.clone());
            if v.contains("BEGIN") {
                let h = sha256(v.as_bytes());
                words.push(h[..16].to_string());
                words.push(h);
                for body in v.lines().filter(|l| !l.starts_with('-')) {
                    assert!(body.as_bytes().windows(12).all(|piece| !holds(line, piece) && !holds(&log, piece)), "I-T21: a pair's body in a log line:\n{line}{log}");
                }
            }
        }
        for w in &words {
            assert!(!line.contains(w.as_str()) && !log.contains(w.as_str()), "I-T21: {w:?} in a log line:\n{line}{log}");
        }
    }
}

fn holds(line: &str, piece: &[u8]) -> bool {
    line.as_bytes().windows(piece.len()).any(|w| w == piece)
}

/// I-T14: all eight parameters valid: the seven files published byte for byte (0640), `fetched` stamped within the run,
/// one get-parameters, the binary downloaded, hashed, installed (0755) and started; a second run writes nothing but
/// `fetched`, and neither restarts nor reloads the relay.
#[test]
fn reload_publishes_the_parameters_and_stamps_the_fetch() {
    let mut w = World::new();
    let v1 = w.complete();
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    for (p, file) in PUBLISHED {
        assert_eq!(text(&w.live(file)), w.value(p), "{file}");
        assert_eq!(mode(&w.live(file)), 0o640, "{file}");
    }
    let fetched: u64 = text(&w.live("fetched")).trim().parse().unwrap();
    assert!((ran.from..=ran.to).contains(&fetched) && mode(&w.live("fetched")) == 0o640, "fetched {fetched}");
    assert_eq!(ran.aws.iter().filter(|l| l.starts_with("ssm ")).cloned().collect::<Vec<_>>(), [get_parameters()]);
    let download = w.root().join("var/lib/ai-env-relay/stage/download");
    let get = format!("s3api get-object --bucket {BUCKET} --key relay/ai-env-relay-{v1} --region {REGION} --endpoint-url https://s3.{REGION}.amazonaws.com {}", download.display());
    assert!(ran.aws.contains(&get), "{:#?}", ran.aws);
    assert!(!download.exists());
    assert_eq!(w.current(), binary_name(&v1));
    assert_eq!(std::fs::read(w.libexec(&binary_name(&v1))).unwrap(), V1);
    assert_eq!(mode(&w.libexec(&binary_name(&v1))), 0o755);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service", "reset-failed ai-env-relay.service", "restart ai-env-relay.service", "is-active ai-env-relay.service"]);
    assert!(
        ran.line.starts_with("ai-env-relay-reload: ok fetched=") && ran.line.ends_with(&format!(" changed=workers,grants,token-signers,agent-key,agent-revoked,access,tls absent=none artifact={v1} tls=present relay=active")),
        "{}",
        ran.line
    );

    let before: Vec<u64> = PUBLISHED.iter().map(|(_, f)| std::fs::metadata(w.live(f)).unwrap().ino()).collect();
    let again = w.run(&[]);
    assert_eq!(again.code, 0, "{}", again.line);
    assert_eq!(PUBLISHED.iter().map(|(_, f)| std::fs::metadata(w.live(f)).unwrap().ino()).collect::<Vec<_>>(), before, "nothing written but fetched");
    assert_eq!(again.systemctl, ["is-active ai-env-relay.service"], "neither a restart nor a reload");
    assert!(!again.aws.iter().any(|l| l.starts_with("s3api")), "the installed binary is not fetched again");
    assert!(again.line.contains(" changed=none absent=none "), "{}", again.line);

    // A state directory gone is made again in §3.3's modes, not the unit's umask (077): itself and live/ 0750, stage/ 0700.
    let state = w.root().join("var/lib/ai-env-relay");
    std::fs::remove_dir_all(&state).unwrap();
    let third = w.run(&[]);
    assert_eq!(third.code, 0, "{}", third.line);
    assert_eq!([mode(&state), mode(&state.join("live")), mode(&state.join("stage"))], [0o750, 0o750, 0o700]);
    assert_eq!(text(&w.live("workers.json")), w.value("workers"), "published again");
}

/// The relay before this one goes on with `artifact` and `peers` in the same store. This server asks for neither, installs
/// nothing that they name and writes no list for the kernel.
#[test]
fn reload_takes_its_own_binary_and_no_peers() {
    let mut w = World::new();
    let old = w.binary(V2);
    let named = w.value("binary");
    w.set("artifact", &named);
    w.set("peers", &json!([{"cidr": "198.51.100.0/24", "label": "lab", "not_after": "2099-12-31T23:59:59Z"}]).to_string());
    let v1 = w.complete();
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert_eq!(ran.aws[0], get_parameters());
    assert_eq!(w.current(), binary_name(&v1));
    assert!(!w.libexec(&binary_name(&old)).exists() && !w.live("peers.json").exists());
    let written: Vec<_> = std::fs::read_dir(w.root().join("etc/ai-env-relay")).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(written, ["reload.env"], "the kernel's lists are the boot script's");
}

/// I-T15: a list document deleted from SSM is removed from live/ (the relay told to reload), as is an invalid one (the
/// run then fails, naming it): `{`, a 4097-byte value, a value with a NUL. A removed whitelist never stays in force.
#[test]
fn reload_removes_a_deleted_authorization_document_and_an_invalid_one() {
    let mut w = World::new();
    w.complete();
    assert_eq!(w.run(&[]).code, 0);
    w.delete("workers");
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(!w.live("workers.json").exists() && ran.line.contains(" changed=workers absent=workers "), "{}", ran.line);
    assert!(ran.systemctl.contains(&"reload ai-env-relay.service".to_string()), "{:?}", ran.systemctl);
    w.set("grants", "{");
    let ran = w.run(&[]);
    assert_eq!(ran.code, 1, "{}", ran.line);
    assert!(!w.live("grants.json").exists() && ran.line.contains(" why=grants: not JSON"), "{}", ran.line);
    w.set("grants", &placeholder(2));
    assert_eq!(w.run(&[]).code, 0);
    for (value, why) in [(format!("[{}0]", "0,".repeat(2047)), "token-signers: over 4096 bytes"), (format!("{}\u{0}", placeholder(3)), "token-signers: not printable ASCII")] {
        w.set("token-signers", &placeholder(3));
        assert_eq!(w.run(&[]).code, 0);
        assert!(w.live("token-signers.json").exists());
        w.set("token-signers", &value);
        let ran = w.run(&[]);
        assert_eq!(ran.code, 1, "{}", ran.line);
        assert!(!w.live("token-signers.json").exists() && ran.line.contains(&format!(" why={why}")), "{why}: {}", ran.line);
    }
}

/// I-T16: an invalid new pair (no key block, two key blocks, a certificate after the key) leaves tls.pem as it was and
/// fails the run; a deleted pair is removed and the relay waits for one (no start); a new valid pair replaces the file
/// and reloads the relay. live/ never holds a certificate or a key of its own ([`World::run`]).
#[test]
fn reload_keeps_the_tls_pair_whole() {
    let mut w = World::new();
    w.complete();
    assert_eq!(w.run(&[]).code, 0);
    let pair = text(&w.live("tls.pem"));
    let (cert, key) = (random_pem("CERTIFICATE"), random_pem(KEY_LABEL));
    for (what, value) in [("no key block", cert.clone()), ("two key blocks", format!("{cert}{key}{key}")), ("a certificate after the key", format!("{cert}{key}{cert}"))] {
        w.set("tls", &value);
        let ran = w.run(&[]);
        assert_eq!(ran.code, 1, "{what}: {}", ran.line);
        assert_eq!(text(&w.live("tls.pem")), pair, "{what}: tls.pem unchanged");
        assert!(ran.line.contains(" why=tls: not certificates then one PKCS#8 key block"), "{what}: {}", ran.line);
    }
    w.delete("tls");
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(!w.live("tls.pem").exists() && ran.line.ends_with(" tls=absent relay=waiting-for-tls"), "{}", ran.line);
    assert!(!ran.systemctl.iter().any(|c| c.starts_with("restart ") || c.starts_with("start ")), "no start: {:?}", ran.systemctl);
    let renewed = tls_pair();
    w.set("tls", &renewed);
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert_eq!(text(&w.live("tls.pem")), renewed);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service", "reload ai-env-relay.service"]);
}

/// I-T17: a binary is installed only when its SHA-256 is the parameter's: another object's bytes, an object over 64
/// MiB and a missing object each install nothing and fail the run; a good one is installed 0755 under its sha16,
/// `current` switched to it and `previous` naming the old one, through one pinned `s3api get-object`.
#[test]
fn reload_installs_a_new_binary_only_with_its_hash() {
    let mut w = World::new();
    let v1 = w.complete();
    assert_eq!(w.run(&[]).code, 0);
    let v2 = w.binary(V2);
    let object = w.object(&format!("relay/ai-env-relay-{v2}"));
    let download = w.root().join("var/lib/ai-env-relay/stage/download");
    let get = format!("s3api get-object --bucket {BUCKET} --key relay/ai-env-relay-{v2} --region {REGION} --endpoint-url https://s3.{REGION}.amazonaws.com {}", download.display());
    for what in ["another object's bytes", "an object over 64 MiB", "no object"] {
        let why = match what {
            "another object's bytes" => {
                std::fs::write(&object, V1).unwrap();
                "the artifact's SHA-256 is not the parameter's: nothing installed"
            }
            "an object over 64 MiB" => {
                std::fs::File::create(&object).unwrap().set_len((64 << 20) + 1).unwrap();
                "the artifact is over 64 MiB: nothing installed"
            }
            _ => {
                std::fs::remove_file(&object).unwrap();
                "get-object: An error occurred (NoSuchKey)"
            }
        };
        let ran = w.run(&[]);
        assert_eq!(ran.code, 1, "{what}: {}", ran.line);
        assert!(ran.line.contains(why) && ran.line.contains(": nothing installed"), "{what}: {}", ran.line);
        assert_eq!(ran.aws.iter().filter(|l| l.starts_with("s3api")).cloned().collect::<Vec<_>>(), std::slice::from_ref(&get), "{what}");
        assert_eq!(w.current(), binary_name(&v1), "{what}: current unchanged");
        assert!(!w.libexec(&binary_name(&v2)).exists() && !download.exists(), "{what}: nothing installed");
    }
    std::fs::write(&object, V2).unwrap();
    w.good = format!("{} {}", binary_name(&v1), binary_name(&v2));
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert_eq!(std::fs::read(w.libexec(&binary_name(&v2))).unwrap(), V2);
    assert_eq!(mode(&w.libexec(&binary_name(&v2))), 0o755);
    assert_eq!((w.current(), w.previous()), (binary_name(&v2), format!("{}\n", binary_name(&v1))));
    assert!(ran.line.ends_with(&format!(" artifact={v2} tls=present relay=active")), "{}", ran.line);

    // The cap holds while the download is written (RLIMIT_FSIZE in the child), so an object over it never fills the
    // disk: a writer of 5000 bytes under a cap of 1001 stops there, and fails.
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("object"), [b'a'; 5000]).unwrap();
    let capped = reload_module(t.path(), "code, _, _ = m.call(['/bin/sh', '-c', 'cat object > download'], 10, 1001)\nprint(json.dumps([code, os.path.getsize('download')]))", &[]);
    let capped: Value = serde_json::from_str(capped.trim()).unwrap();
    assert!(capped[0] != 0 && capped[1] == 1001, "{capped}");
}

/// I-T18: a new binary that does not come up within the wait is rolled back to the old one (restarted again, the run
/// failed, `rollback=<old sha16>`) and refused; with neither coming up the relay is `failed`, the old binary restarted
/// alone. A binary beyond `current` and `previous` is removed only after a run that succeeded: here the next
/// parameter's, which is tried.
#[test]
fn reload_rolls_back_a_binary_that_does_not_start() {
    let mut w = World::new();
    let v1 = w.complete();
    assert_eq!(w.run(&[]).code, 0);
    let stale = w.libexec("ai-env-relay-00000000000000aa");
    std::fs::write(&stale, b"an older relay").unwrap();
    let v2 = w.binary(V2);
    let ran = w.run(&[]);
    assert_eq!(ran.code, 1, "{}", ran.line);
    assert!(ran.line.ends_with(&format!(" relay=active rollback={v1} why=the new binary did not come up: rolled back")), "{}", ran.line);
    assert_eq!(ran.systemctl.iter().filter(|c| *c == "restart ai-env-relay.service").count(), 2, "{:?}", ran.systemctl);
    assert!(w.current() == binary_name(&v1) && w.libexec(&binary_name(&v2)).exists(), "back on the old binary");
    assert!(stale.exists(), "nothing pruned after a failed run");
    w.good = String::new();
    let ran = w.run(&[]);
    assert_eq!(ran.code, 1, "{}", ran.line);
    assert!(ran.line.contains(" relay=failed ") && !ran.line.contains(" rollback="), "{}", ran.line);
    assert_eq!(ran.systemctl.iter().filter(|c| *c == "restart ai-env-relay.service").count(), 1, "the old binary alone: {:?}", ran.systemctl);
    assert!(w.current() == binary_name(&v1) && stale.exists());
    let v3 = w.binary(V3);
    w.good = format!("{} {}", binary_name(&v1), binary_name(&v3));
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert_eq!((w.current(), w.previous()), (binary_name(&v3), format!("{}\n", binary_name(&v1))));
    assert!(!stale.exists() && !w.libexec(&binary_name(&v2)).exists() && w.libexec(&binary_name(&v1)).exists(), "pruned to current and previous");
}

/// I-T54: a binary rolled back is refused until the parameter names another: the runs after the rollback download
/// nothing, switch nothing and leave the old binary running (each fails, naming the refused one; a changed list still
/// reaches the relay); a binary the parameter names next is tried, and its success ends the refusal.
#[test]
fn reload_never_switches_again_to_a_binary_it_rolled_back() {
    let mut w = World::new();
    let v1 = w.complete();
    assert_eq!(w.run(&[]).code, 0);
    let v2 = w.binary(V2);
    let ran = w.run(&[]);
    assert!(ran.code == 1 && ran.line.contains(&format!(" rollback={v1} ")), "{}", ran.line);
    let state = w.root().join("var/lib/ai-env-relay");
    assert_eq!(text(&state.join("refused")), format!("{}\n", binary_name(&v2)));
    assert!(!state.join("trying").exists(), "the verdict is in");
    for changed in [false, true] {
        if changed {
            w.set("grants", &placeholder(4));
        }
        let ran = w.run(&[]);
        assert_eq!(ran.code, 1, "{}", ran.line);
        let why = format!(" artifact={v2} tls=present relay=active why={v2} did not come up: not switched to again until the parameter names another binary");
        assert!(ran.line.ends_with(&why), "{}", ran.line);
        let reload = if changed { vec!["reload ai-env-relay.service"] } else { vec![] };
        assert_eq!(ran.systemctl, [vec!["is-active ai-env-relay.service"], reload].concat(), "the old binary left running");
        assert!(!ran.aws.iter().any(|l| l.starts_with("s3api")) && w.current() == binary_name(&v1), "nothing downloaded or switched");
    }
    let v3 = w.binary(V3);
    w.good = format!("{} {}", binary_name(&v1), binary_name(&v3));
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert_eq!(w.current(), binary_name(&v3));
    assert!(!state.join("refused").exists() && !state.join("trying").exists());
}

/// I-T55: a run cut off between the switch and its verdict (the unit's TimeoutStartSec, a reboot, a stop) leaves
/// `trying` naming the new, current binary while the old one still runs; the next run judges that trial: the new binary
/// restarted, then kept when it comes up, else rolled back and refused.
#[test]
fn reload_judges_the_trial_a_cut_off_run_left() {
    for comes_up in [true, false] {
        let mut w = World::new();
        let v1 = w.complete();
        assert_eq!(w.run(&[]).code, 0);
        let v2 = w.binary(V2);
        let state = w.root().join("var/lib/ai-env-relay");
        std::fs::write(w.libexec(&binary_name(&v2)), V2).unwrap();
        std::fs::write(state.join("previous"), format!("{}\n", binary_name(&v1))).unwrap();
        std::fs::write(state.join("trying"), format!("{}\n", binary_name(&v2))).unwrap();
        std::fs::remove_file(w.libexec("current")).unwrap();
        std::os::unix::fs::symlink(binary_name(&v2), w.libexec("current")).unwrap();
        if comes_up {
            w.good = format!("{} {}", binary_name(&v1), binary_name(&v2));
        }
        let ran = w.run(&[]);
        assert!(ran.systemctl.contains(&"restart ai-env-relay.service".to_string()), "{comes_up}: the trial judged: {:?}", ran.systemctl);
        assert!(!ran.aws.iter().any(|l| l.starts_with("s3api")) && !state.join("trying").exists(), "{comes_up}: {:?}", ran.aws);
        if comes_up {
            assert_eq!((ran.code, w.current()), (0, binary_name(&v2)), "{}", ran.line);
        } else {
            assert!(ran.code == 1 && ran.line.contains(&format!(" relay=active rollback={v1} ")), "{}", ran.line);
            assert_eq!((w.current(), text(&state.join("refused"))), (binary_name(&v1), format!("{}\n", binary_name(&v2))));
        }
    }
}

/// I-T19: without a TLS pair the binary is installed but the relay neither started nor restarted (it waits for the
/// pair); the run after the pair arrives starts it.
#[test]
fn reload_waits_for_the_tls_pair_before_starting_the_relay() {
    let mut w = World::new();
    for (p, n) in [("workers", 1), ("grants", 2), ("token-signers", 3)] {
        w.set(p, &placeholder(n));
    }
    let v1 = w.binary(V1);
    w.good = binary_name(&v1);
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert_eq!(w.current(), binary_name(&v1));
    assert!(ran.line.contains(" absent=agent-key,agent-revoked,access,tls ") && ran.line.ends_with(" tls=absent relay=waiting-for-tls"), "{}", ran.line);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service"], "no restart or start");
    w.set("tls", &tls_pair());
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(ran.systemctl.contains(&"restart ai-env-relay.service".to_string()) && ran.line.ends_with(" tls=present relay=active"), "{}: {:?}", ran.line, ran.systemctl);
}

/// I-T20: with the relay active on the current binary, a changed list sends exactly one `systemctl reload`, an
/// unchanged run none.
#[test]
fn reload_reloads_the_relay_on_a_change_and_only_then() {
    let mut w = World::new();
    w.complete();
    assert_eq!(w.run(&[]).code, 0);
    w.set("grants", &placeholder(4));
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service", "reload ai-env-relay.service"]);
    assert!(ran.line.contains(" changed=grants "), "{}", ran.line);
    let ran = w.run(&[]);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service"]);
}

/// I-T21: every run of I-T14 to I-T22 checks its line and the whole reload.log ([`World::never_logged`]); this one walks
/// the lines that name a parameter (an invalid list, an invalid pair, a failed fetch, a rollback) and reads reload.log
/// itself: one line per run, each word after the verdict a key of I-R36's.
#[test]
fn reload_never_logs_a_value() {
    let mut w = World::new();
    w.complete();
    assert_eq!(w.run(&[]).code, 0);
    w.set("grants", "{\"placeholder\": NaN}");
    w.set("tls", &format!("{}{}", tls_pair(), random_pem(KEY_LABEL)));
    let ran = w.run(&[]);
    assert!(ran.code == 1 && ran.line.contains(" why=grants: not JSON; tls: not certificates then one PKCS#8 key block"), "{}", ran.line);
    assert_eq!(w.run(&[("FAIL_OP", "ssm get-parameters")]).code, 1);
    w.binary(V2);
    assert_eq!(w.run(&[]).code, 1);
    let log = text(&w.root().join("var/log/ai-env-relay/reload.log"));
    assert_eq!(log.lines().count(), 4, "{log}");
    let keys = ["fetched", "changed", "absent", "artifact", "tls", "relay", "rollback", "why"];
    for line in log.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        assert!(words[0] == "ai-env-relay-reload:" && (words[1] == "ok" || words[1] == "FAILED"), "{line}");
        let named: Vec<&str> = words[2..].iter().take_while(|word| !word.starts_with("why=")).map(|word| word.split('=').next().unwrap()).collect();
        assert!(named.iter().all(|k| keys.contains(k)), "{line}");
    }
}

/// I-T22: a fetch that fails three times fails the run closed: `fetched=none`, live/ as it was (not even the stamp),
/// no systemctl call.
#[test]
fn reload_fails_closed_on_a_failed_fetch() {
    let mut w = World::new();
    w.complete();
    assert_eq!(w.run(&[]).code, 0);
    let before = w.snapshot();
    let ran = w.run(&[("FAIL_OP", "ssm get-parameters")]);
    assert_eq!(ran.code, 1, "{}", ran.line);
    assert_eq!(ran.aws, vec![get_parameters(); 3], "three tries");
    assert!(ran.line.contains(" fetched=none ") && ran.line.contains(" why=get-parameters: An error occurred (AccessDeniedException)"), "{}", ran.line);
    assert_eq!(w.snapshot(), before, "live/ untouched");
    assert_eq!(ran.systemctl, Vec::<String>::new());
}

/// I-T23: outside a test root every knob is ignored: a bad environment exits 2 with I-R29's text, and the aws and
/// systemctl the knobs name are never run; the unit's `Run`, built from every knob without `AI_ENV_RELAY_ROOT`, takes
/// none of them (the instance's paths, `aws`, `systemctl`, `swapon`, 60 s), and with it takes them all.
#[test]
fn reload_ignores_its_knobs_outside_a_test_root() {
    let t = tempfile::tempdir().unwrap();
    let fake = t.path().join("logged");
    executable(&fake, &format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> {:?}\n", t.path().join("called").display().to_string()));
    for (prefix, region) in [(None, "eu-central-1"), (Some("ai-env/relay"), "eu-central-1"), (Some("/ai-env/relay"), "eu-central")] {
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.env_clear();
        cmd.arg("-I")
            .arg(program())
            .env("PATH", "/usr/bin:/bin")
            .env("REGION", region)
            .env("AI_ENV_RELAY_AWS", &fake)
            .env("AI_ENV_RELAY_SYSTEMCTL", &fake)
            .env("AI_ENV_RELAY_WAIT_S", "2");
        match prefix {
            Some(p) => cmd.env("PARAM_PREFIX", p),
            None => cmd.env_remove("PARAM_PREFIX"),
        };
        let o = out(&mut cmd);
        assert_eq!(o.status.code(), Some(2), "{prefix:?} {region}: {}", stderr(&o));
        assert_eq!(stderr(&o), "ai-env-relay-reload: reload.env: PARAM_PREFIX or REGION missing or malformed\n");
    }
    assert!(!t.path().join("called").exists(), "the fake was run");

    // The runs above stop at the environment check, before any knob is read: the knobs themselves, on the unit's Run.
    let root = t.path().join("root").display().to_string();
    let runs = reload_module(
        t.path(),
        "knobs = {'AI_ENV_RELAY_AWS': 'fake-aws', 'AI_ENV_RELAY_SYSTEMCTL': 'fake-systemctl', 'AI_ENV_RELAY_SWAPON': 'fake-swapon', 'AI_ENV_RELAY_WAIT_S': '2'}\n\
         for env in (knobs, dict(knobs, AI_ENV_RELAY_ROOT=sys.argv[2])):\n    \
             r = m.Run(env)\n    \
             print(json.dumps([r.aws, r.systemctl, r.swapon, r.wait_s, r.libexec, r.state, r.log, r.proc_swaps, r.swapfile]))",
        &[root.as_str()],
    );
    let runs: Vec<Value> = runs.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let run = |programs: [&str; 3], wait: u32, r: &str| {
        json!([
            programs[0],
            programs[1],
            programs[2],
            wait,
            format!("{r}/usr/local/libexec/ai-env-relay"),
            format!("{r}/var/lib/ai-env-relay"),
            format!("{r}/var/log/ai-env-relay/reload.log"),
            format!("{r}/proc/swaps"),
            format!("{r}/swapfile"),
        ])
    };
    assert_eq!(
        runs,
        [run(["aws", "systemctl", "swapon"], 60, ""), run(["fake-aws", "fake-systemctl", "fake-swapon"], 2, &root)],
        "without the root, then with it"
    );
}

/// I-T67 (R-147, R-144): `access` is published as the other lists, and its absence is no fault. PARAMETERS holds it right
/// before `tls`, LISTS last; the run's one `get-parameters` names it. Never written: `absent=access`, no file, the run ok,
/// the binary installed and the relay up, on every run (B2.3 of the runbook). Its first value: live/access.json byte for
/// byte, 0640, one new file while the others keep theirs, `changed=access absent=none` and the relay told once; an
/// unchanged run tells it nothing. A new value: the same. Deleted: removed, the run ok, the relay told. Refused by the
/// reload (not JSON, over 4096 bytes, not printable ASCII): removed, the run failed naming it and no value, every other
/// list stays as it was and the rest of the run goes on. The relay judges what the reload lets through: a list it refuses
/// still reaches live/.
#[test]
fn the_reload_publishes_access_as_the_other_lists() {
    let mut w = World::new();
    w.complete();
    w.delete("access");
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(ran.line.contains(" changed=workers,grants,token-signers,agent-key,agent-revoked,tls absent=access ") && ran.line.ends_with(" tls=present relay=active"), "{}", ran.line);
    assert!(!w.live("access.json").exists());
    assert_eq!(ran.aws.iter().filter(|l| l.starts_with("ssm ")).cloned().collect::<Vec<_>>(), [get_parameters()]);
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(ran.line.contains(" changed=none absent=access "), "{}", ran.line);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service"], "nothing to tell the relay");

    // Its first value: one new file, the relay told once.
    let inode = |w: &World, f: &str| std::fs::metadata(w.live(f)).unwrap().ino();
    let others = PUBLISHED.iter().filter(|(p, _)| *p != "access").map(|(_, f)| *f);
    let before: Vec<(&str, u64)> = others.clone().map(|f| (f, inode(&w, f))).collect();
    w.set("access", &access(&["g-a"]));
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(ran.line.contains(" changed=access absent=none "), "{}", ran.line);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service", "reload ai-env-relay.service"]);
    assert_eq!((text(&w.live("access.json")), mode(&w.live("access.json"))), (w.value("access"), 0o640));
    for (f, ino) in &before {
        assert_eq!(inode(&w, f), *ino, "{f}: access.json alone written");
    }
    let ran = w.run(&[]);
    assert!(ran.code == 0 && ran.line.contains(" changed=none absent=none "), "{}", ran.line);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service"], "an unchanged list tells the relay nothing");

    // A new value: the file replaced, by one new file.
    let ino = inode(&w, "access.json");
    w.set("access", &access(&["g-a", "g-b"]));
    let ran = w.run(&[]);
    assert!(ran.code == 0 && ran.line.contains(" changed=access absent=none "), "{}", ran.line);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service", "reload ai-env-relay.service"]);
    assert!(text(&w.live("access.json")) == w.value("access") && inode(&w, "access.json") != ino);

    // Deleted: removed, the run ok, the relay told.
    w.delete("access");
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(!w.live("access.json").exists() && ran.line.contains(" changed=access absent=access "), "{}", ran.line);
    assert_eq!(ran.systemctl, ["is-active ai-env-relay.service", "reload ai-env-relay.service"]);

    // What the reload refuses: removed, the run failed, naming the parameter and no value; nothing else moves.
    let over = format!("[\"{}\"]", "0".repeat(4094));
    let not_ascii = format!("{}\u{0}", access(&["g-a"]));
    let unfinished = access(&["g-a"]).replace("]", "");
    for (value, why) in [(unfinished.as_str(), "access: not JSON"), (over.as_str(), "access: over 4096 bytes"), (not_ascii.as_str(), "access: not printable ASCII")] {
        w.set("access", &access(&["g-a"]));
        assert_eq!(w.run(&[]).code, 0);
        let before: Vec<(&str, u64)> = others.clone().map(|f| (f, inode(&w, f))).collect();
        w.set("access", value);
        let ran = w.run(&[]);
        assert_eq!(ran.code, 1, "{why}: {}", ran.line);
        assert!(!w.live("access.json").exists() && ran.line.contains(&format!(" why={why}")) && ran.line.contains(" changed=access absent=none "), "{why}: {}", ran.line);
        assert_eq!(ran.systemctl, ["is-active ai-env-relay.service", "reload ai-env-relay.service"], "{why}: the relay told, and never restarted");
        for (f, ino) in &before {
            assert_eq!(inode(&w, f), *ino, "{why}: {f} stays");
        }
    }

    // Alone: a list the reload refuses stops nothing after it. `fetched` is stamped and the TLS pair, published next, moves.
    w.set("access", &access(&["g-a"]));
    assert_eq!(w.run(&[]).code, 0);
    w.set("access", "{");
    w.set("tls", &tls_pair());
    let ran = w.run(&[]);
    assert_eq!(ran.code, 1, "{}", ran.line);
    assert!(ran.line.contains(" changed=access,tls absent=none ") && ran.line.contains(" why=access: not JSON") && !ran.line.contains(" fetched=none "), "{}", ran.line);
    assert_eq!(text(&w.live("tls.pem")), w.value("tls"));

    // What only the relay refuses (R-143): JSON, published byte for byte, and judged there.
    w.set("access", &placeholder(4));
    let ran = w.run(&[]);
    assert!(ran.code == 0 && ran.line.contains(" changed=access absent=none "), "{}", ran.line);
    assert_eq!(text(&w.live("access.json")), w.value("access"));
    assert!(ai_env_worker::policy::parse_access(&w.value("access")).is_err(), "a value R-143 refuses");
}

/// The two agent lists, `agent-key` and `agent-revoked`, are published as `access` is: absent, no file and no fault; a
/// value, byte for byte, 0640, the relay told; what the reload refuses, removed at once with the other one left as it was,
/// so that a relay never goes on with a key or a revocation list that can no longer be read.
#[test]
fn the_reload_publishes_the_agent_lists_as_the_others() {
    let mut w = World::new();
    w.complete();
    for (list, other) in [("agent-key", "agent-revoked"), ("agent-revoked", "agent-key")] {
        let (file, beside) = (w.live(&format!("{list}.json")), w.live(&format!("{other}.json")));
        w.delete(list);
        let ran = w.run(&[]);
        assert!(ran.code == 0 && ran.line.contains(&format!(" absent={list} ")) && ran.line.ends_with(" relay=active"), "{}", ran.line);
        assert!(!file.exists() && beside.exists(), "{list}");
        w.set(list, "[]");
        let ran = w.run(&[]);
        assert!(ran.code == 0 && ran.line.contains(&format!(" changed={list} absent=none ")), "{}", ran.line);
        assert_eq!(ran.systemctl, ["is-active ai-env-relay.service", "reload ai-env-relay.service"], "{list}: the relay told once");
        assert_eq!((text(&file), mode(&file)), ("[]".to_string(), 0o640), "{list}");
        w.set(list, "[");
        let ran = w.run(&[]);
        assert!(ran.code == 1 && ran.line.contains(&format!(" changed={list} absent=none ")) && ran.line.contains(&format!(" why={list}: not JSON")), "{}", ran.line);
        assert!(!file.exists() && beside.exists(), "{list}: removed, the other stays");
        w.set(list, "[]");
        assert_eq!(w.run(&[]).code, 0, "{list}");
    }
}

/// I-T61 (R-95): a root volume over 90 % full (the runs' `statvfs` stub) puts `disk` first in the run line's `why=`
/// list and does nothing more: with nothing else failed the run is `ok`, exits 0 and prunes (a binary beyond current
/// and previous is removed); with a failure the list is `disk; <the failure>`, the run FAILED as the failure makes it.
/// At 90 % and 89 % no `disk`. reload.log carries the word too (`relay status` reads it there, §RS.3.2 row 4).
#[test]
fn the_reload_says_why_disk() {
    let mut w = World::new();
    w.complete();
    assert_eq!(w.run(&[]).code, 0);
    let stale = w.libexec("ai-env-relay-00000000000000aa");
    std::fs::write(&stale, b"an older relay").unwrap();
    w.disk = 91;
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(ran.line.starts_with("ai-env-relay-reload: ok ") && ran.line.ends_with(" relay=active why=disk"), "{}", ran.line);
    assert!(!stale.exists(), "pruned: disk fails nothing");
    w.set("grants", "{");
    let ran = w.run(&[]);
    assert_eq!(ran.code, 1, "{}", ran.line);
    assert!(ran.line.starts_with("ai-env-relay-reload: FAILED ") && ran.line.ends_with(" why=disk; grants: not JSON"), "{}", ran.line);
    w.set("grants", &placeholder(2));
    for used in [90, 89] {
        w.disk = used;
        let ran = w.run(&[]);
        assert_eq!(ran.code, 0, "{}", ran.line);
        assert!(!ran.line.contains(" why="), "{used} %: {}", ran.line);
    }
    let log = text(&w.root().join("var/log/ai-env-relay/reload.log"));
    assert_eq!(log.lines().filter(|l| l.contains(" why=disk")).count(), 2, "{log}");
}

/// I-T63 (LD-R57): every run reads /proc/swaps. /swapfile listed: nothing more. Not listed: `swapon /swapfile`, and with
/// that nothing more is said. Still off: `swap` joins `why=` after `disk`, before the failures: no failure, no exit code,
/// the prune goes on. The run whose fetch fails reads it too; a /proc/swaps that cannot be read counts as off; another
/// file listed is not /swapfile. The messenger's encrypted swap counts as on.
#[test]
fn the_reload_keeps_the_swap_on() {
    let mut w = World::new();
    w.complete();
    let (swaps, swapfile) = (w.root().join("proc/swaps"), w.root().join("swapfile").display().to_string());
    let listed = format!("{SWAPS_HEADER}{swapfile} file 524284 0 -2\n");
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(ran.swapon.is_empty() && !ran.line.contains(" why="), "on: nothing more: {:?} {}", ran.swapon, ran.line);

    // Off, and turned on again.
    std::fs::write(&swaps, SWAPS_HEADER).unwrap();
    let ran = w.run(&[]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert_eq!(ran.swapon, std::slice::from_ref(&swapfile), "swapon /swapfile");
    assert!(!ran.line.contains(" why="), "{}", ran.line);
    assert_eq!(text(&swaps), listed);
    assert!(w.run(&[]).swapon.is_empty(), "on again: nothing more");

    // Off, and it stays off: said, and nothing fails.
    let stale = w.libexec("ai-env-relay-00000000000000aa");
    std::fs::write(&stale, b"an older relay").unwrap();
    std::fs::write(&swaps, SWAPS_HEADER).unwrap();
    let ran = w.run(&[("FAKE_SWAPON_FAIL", "1")]);
    assert_eq!(ran.code, 0, "not a failure: {}", ran.line);
    assert_eq!(ran.swapon.len(), 1);
    assert!(ran.line.starts_with("ai-env-relay-reload: ok ") && ran.line.ends_with(" relay=active why=swap"), "{}", ran.line);
    assert!(!stale.exists(), "pruned: swap fails nothing");
    assert!(text(&w.root().join("var/log/ai-env-relay/reload.log")).lines().last().is_some_and(|l| l.ends_with(" why=swap")), "`make relay-logs` reads it there");

    // After `disk`, before the failures.
    w.disk = 91;
    let ran = w.run(&[("FAKE_SWAPON_FAIL", "1")]);
    assert_eq!(ran.code, 0, "{}", ran.line);
    assert!(ran.line.ends_with(" why=disk; swap"), "{}", ran.line);
    w.set("grants", "{");
    let ran = w.run(&[("FAKE_SWAPON_FAIL", "1")]);
    assert_eq!(ran.code, 1, "{}", ran.line);
    assert!(ran.line.starts_with("ai-env-relay-reload: FAILED ") && ran.line.ends_with(" why=disk; swap; grants: not JSON"), "{}", ran.line);
    w.disk = 50;
    w.set("grants", &placeholder(2));

    // Every run: one whose fetch fails too.
    let ran = w.run(&[("FAKE_SWAPON_FAIL", "1"), ("FAIL_OP", "ssm get-parameters")]);
    assert_eq!((ran.code, ran.swapon.len()), (1, 1), "{}", ran.line);
    assert!(ran.line.contains(" why=swap; get-parameters: "), "{}", ran.line);

    // Unreadable, or another file listed: off.
    std::fs::remove_file(&swaps).unwrap();
    let ran = w.run(&[("FAKE_SWAPON_FAIL", "1")]);
    assert_eq!((ran.code, ran.swapon.len()), (0, 1), "{}", ran.line);
    assert!(ran.line.ends_with(" why=swap"), "{}", ran.line);
    std::fs::write(&swaps, format!("{SWAPS_HEADER}{swapfile}.new file 524284 0 -2\n/dev/nvme0n1p9 partition 524284 0 -3\n")).unwrap();
    let ran = w.run(&[("FAKE_SWAPON_FAIL", "1")]);
    assert_eq!(ran.swapon.len(), 1, "{}", ran.line);
    assert!(ran.line.ends_with(" why=swap"), "{}", ran.line);

    // The messenger's encrypted swap (relay/messenger-aws.py) is swap enough, and its keys stay. Another device mapper
    // volume is none; and before the swapfile goes on, which is not encrypted, the messenger loses its keys.
    let (uuid, keys) = (w.root().join("sys/block/dm-0/dm/uuid"), w.root().join("run/ai-env-relay-aws/aws.json"));
    for file in [&uuid, &keys] {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    }
    std::fs::write(&keys, "{}").unwrap();
    std::fs::write(&uuid, "CRYPT-PLAIN-ai-env-swap\n").unwrap();
    std::fs::write(&swaps, format!("{SWAPS_HEADER}/dev/dm-0 partition 524284 0 -3\n")).unwrap();
    let ran = w.run(&[]);
    assert!(ran.swapon.is_empty() && !ran.line.contains(" why=") && keys.exists(), "{:?} {}", ran.swapon, ran.line);
    std::fs::write(&uuid, "LVM-x\n").unwrap();
    let ran = w.run(&[]);
    assert_eq!(ran.swapon, std::slice::from_ref(&swapfile), "{}", ran.line);
    assert!(!keys.exists(), "no messages in memory while plain swap is on");
}
