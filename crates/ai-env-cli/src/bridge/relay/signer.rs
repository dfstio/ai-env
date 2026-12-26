//! `ai-env-agent-signer`, the Swift helper that keeps the agent tokens' signing keys in this Mac's Secure Enclave
//! (tools/agent-signer/main.swift; `make agent-signer`, `make install`). One run is one JSON object on its stdin and one
//! on its stdout, one key and one op: `keygen` and `pubkey` show no dialog, `sign` shows one Touch ID dialog for its
//! whole batch. What comes back is checked by the caller: nothing here says that a signature is good.
use super::cli::note;
use crate::bridge::doctor::{capture, without_credentials};
use crate::errors::CliError;
use ai_env_worker::mldsa::MlDsa65Public;
use base64::Engine as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// The helper's name, beside `ai-env`.
pub(crate) const HELPER: &str = "ai-env-agent-signer";
/// `make` with what puts it there.
pub(crate) const MAKE_IT: &str = "make agent-signer install";
/// How long `sign` may take: the helper gives a touch 60 s.
const SIGN_WAIT: Duration = Duration::from_secs(75);
/// How long `keygen` and `pubkey` may take.
const QUIET_WAIT: Duration = Duration::from_secs(10);
/// The longest answer read: 32 signatures take 141,300.
const ANSWER_MAX: usize = 262_144;
/// The most inputs of one `sign`: one dialog.
pub(crate) const BATCH_MAX: usize = 32;
/// The longest `reason`, the text of the dialog.
pub(crate) const REASON_MAX: usize = 200;
/// An ML-DSA-65 signature's bytes.
const SIGNATURE_LEN: usize = 3_309;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Why the helper gave no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignerFault {
    /// No helper beside `ai-env` that this user can trust.
    Missing,
    Failed,
    BadInput,
    Cancelled,
    /// Nobody touched the sensor, or the helper did not answer.
    Timeout,
    /// The Secure Enclave refuses the blob, or the key signs without a touch.
    KeyInvalid,
    /// A locked screen, no Touch ID, no session at the screen.
    Unavailable,
}

impl SignerFault {
    /// The helper's words, each with its exit code.
    const WORDS: [(&'static str, i32, SignerFault); 6] = [
        ("failed", 1, SignerFault::Failed),
        ("bad_input", 2, SignerFault::BadInput),
        ("cancelled", 3, SignerFault::Cancelled),
        ("timeout", 4, SignerFault::Timeout),
        ("key_invalid", 5, SignerFault::KeyInvalid),
        ("unavailable", 6, SignerFault::Unavailable),
    ];

    /// The `outcome` of an audit row.
    pub(crate) fn outcome(self) -> &'static str {
        match self {
            SignerFault::Cancelled => "cancelled",
            SignerFault::Timeout => "timeout",
            _ => "failed",
        }
    }
}

/// A run that gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignerError {
    pub(crate) fault: SignerFault,
    pub(crate) message: String,
}

impl SignerError {
    fn new(fault: SignerFault, message: impl Into<String>) -> SignerError {
        SignerError { fault, message: message.into() }
    }

    /// As the command `what` ends with it: 3 for a dialog cancelled or left alone, 5 where Touch ID or the helper is not to
    /// be had, else 1.
    pub(crate) fn into_cli(self, what: &str) -> CliError {
        let text = format!("{what}: {}", self.message);
        match self.fault {
            SignerFault::Cancelled | SignerFault::Timeout => {
                note(&text);
                CliError::Cancelled
            }
            SignerFault::Missing | SignerFault::Unavailable => CliError::AuthUnavailable(text),
            SignerFault::Failed | SignerFault::BadInput | SignerFault::KeyInvalid => CliError::Msg(text),
        }
    }
}

pub(crate) type Signed<T> = std::result::Result<T, SignerError>;

/// An answer: the keys of every op; [`Helper::run`] checks which are there.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    v: u32,
    ok: bool,
    blob: Option<String>,
    public_key: Option<String>,
    signatures: Option<Vec<String>>,
    error: Option<String>,
    message: Option<String>,
}

/// The helper, found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Helper {
    path: PathBuf,
}

impl Helper {
    /// Beside the running `ai-env`.
    pub(crate) fn find() -> Signed<Helper> {
        let exe = std::env::current_exe().map_err(|e| SignerError::new(SignerFault::Missing, format!("cannot find ai-env itself: {e}")))?;
        Helper::beside(&exe)
    }

    /// In the directory that `exe` really is in, never on PATH: a regular file, no symlink, executable, this user's or
    /// root's, and writable by nobody else.
    pub(crate) fn beside(exe: &Path) -> Signed<Helper> {
        let missing = |why: String| SignerError::new(SignerFault::Missing, why);
        let real = std::fs::canonicalize(exe).map_err(|e| missing(format!("{}: {e}", exe.display())))?;
        let path = real.parent().unwrap_or(Path::new("/")).join(HELPER);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return Err(missing(format!("no {HELPER} beside {}: {MAKE_IT}", real.display())));
        };
        // SAFETY: geteuid takes no argument and cannot fail.
        let me = unsafe { libc::geteuid() };
        let why = if !meta.is_file() {
            "is no regular file"
        } else if meta.uid() != me && meta.uid() != 0 {
            "is another user's"
        } else if meta.mode() & 0o022 != 0 {
            "can be written by others"
        } else if meta.mode() & 0o100 == 0 {
            "is not executable"
        } else {
            return Ok(Helper { path });
        };
        Err(missing(format!("{} {why}: {MAKE_IT}", path.display())))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// One run: the answer's fields, if it is an answer to `op`; its fault otherwise. The child sees no credential of this
    /// process and none of its working directory.
    fn run(&self, op: &str, request: &serde_json::Value, wait: Duration) -> Signed<Answer> {
        let mut cmd = Command::new(&self.path);
        without_credentials(&mut cmd).current_dir("/");
        let line = request.to_string();
        let got = capture(cmd, Some(line.as_bytes()), wait).map_err(|e| {
            let fault = if e.contains("timed out") { SignerFault::Timeout } else { SignerFault::Failed };
            SignerError::new(fault, e)
        })?;
        let malformed = || SignerError::new(SignerFault::Failed, format!("{} gave no answer to {op} (exit {})", self.path.display(), got.code.map_or_else(|| "signal".to_string(), |c| c.to_string())));
        if got.stdout.len() > ANSWER_MAX {
            return Err(malformed());
        }
        let answer: Answer = serde_json::from_str(&got.stdout).map_err(|_| malformed())?;
        match (&answer, got.code) {
            (Answer { v: 1, ok: true, error: None, message: None, .. }, Some(0)) => Ok(answer),
            (Answer { v: 1, ok: false, blob: None, public_key: None, signatures: None, error: Some(word), message: Some(message) }, Some(code)) => {
                let fault = SignerFault::WORDS.iter().find(|(w, c, _)| w == word && *c == code).map(|(_, _, fault)| *fault).ok_or_else(malformed)?;
                let text: String = message.chars().filter(|c| !c.is_control()).take(300).collect();
                Err(SignerError::new(fault, text))
            }
            _ => Err(malformed()),
        }
    }

    fn malformed(&self, op: &str) -> SignerError {
        SignerError::new(SignerFault::Failed, format!("{} answered {op} with something else", self.path.display()))
    }

    /// A new key: its blob, of use to this Mac's Secure Enclave alone, and its public half. No dialog.
    pub(crate) fn keygen(&self) -> Signed<(Vec<u8>, MlDsa65Public)> {
        match self.run("keygen", &serde_json::json!({"v": 1, "op": "keygen"}), QUIET_WAIT)? {
            Answer { blob: Some(blob), public_key: Some(key), signatures: None, .. } => {
                let blob = B64.decode(blob).ok().filter(|b| !b.is_empty()).ok_or_else(|| self.malformed("keygen"))?;
                Ok((blob, public_of(&key).ok_or_else(|| self.malformed("keygen"))?))
            }
            _ => Err(self.malformed("keygen")),
        }
    }

    /// The public half of the key of `blob`, which the Secure Enclave took and which asks for a touch. No dialog.
    pub(crate) fn public_key(&self, blob: &[u8]) -> Signed<MlDsa65Public> {
        match self.run("pubkey", &serde_json::json!({"v": 1, "op": "pubkey", "blob": B64.encode(blob)}), QUIET_WAIT)? {
            Answer { blob: None, public_key: Some(key), signatures: None, .. } => public_of(&key).ok_or_else(|| self.malformed("pubkey")),
            _ => Err(self.malformed("pubkey")),
        }
    }

    /// A signature over each of `inputs` (1 to [`BATCH_MAX`]), in order, after one touch; `reason` is what the dialog says.
    pub(crate) fn sign(&self, blob: &[u8], reason: &str, inputs: &[String]) -> Signed<Vec<Vec<u8>>> {
        match self.run("sign", &serde_json::json!({"v": 1, "op": "sign", "blob": B64.encode(blob), "reason": reason, "inputs": inputs}), SIGN_WAIT)? {
            Answer { blob: None, public_key: None, signatures: Some(found), .. } if found.len() == inputs.len() => {
                found.iter().map(|s| B64.decode(s).ok().filter(|b| b.len() == SIGNATURE_LEN).ok_or_else(|| self.malformed("sign"))).collect()
            }
            _ => Err(self.malformed("sign")),
        }
    }
}

fn public_of(b64: &str) -> Option<MlDsa65Public> {
    B64.decode(b64).ok().and_then(|raw| MlDsa65Public::from_raw(&raw).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// `dir/ai-env-agent-signer`, a shell script of `body`, and the helper it is.
    fn script(dir: &Path, body: &str, mode: u32) -> PathBuf {
        let path = dir.join(HELPER);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn missing(exe: &Path) -> String {
        let e = Helper::beside(exe).unwrap_err();
        assert_eq!(e.fault, SignerFault::Missing);
        assert_eq!(e.clone().into_cli("x").exit_code(), 5);
        e.message
    }

    /// The helper is the file beside the real `ai-env`, whatever link started it, and only if nobody else can change it.
    #[test]
    fn the_helper_is_the_file_beside_the_real_ai_env() {
        let (bin, links) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (dir, exe) = (bin.path().canonicalize().unwrap(), bin.path().join("ai-env"));
        std::fs::write(&exe, "").unwrap();
        assert_eq!(missing(&exe), format!("no {HELPER} beside {}: make agent-signer install", dir.join("ai-env").display()));
        assert!(missing(&dir.join("no-ai-env")).contains("No such file"));

        let path = script(&dir, "exit 1", 0o755);
        assert_eq!(Helper::beside(&exe).unwrap().path(), path);
        let link = links.path().join("ai-env");
        std::os::unix::fs::symlink(&exe, &link).unwrap();
        script(links.path(), "exit 1", 0o755);
        assert_eq!(Helper::beside(&link).unwrap().path(), path, "the link's own directory is not asked");

        for (mode, why) in [(0o775, "can be written by others"), (0o757, "can be written by others"), (0o644, "is not executable")] {
            script(&dir, "exit 1", mode);
            assert_eq!(missing(&exe), format!("{} {why}: make agent-signer install", path.display()));
        }
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(links.path().join(HELPER), &path).unwrap();
        assert_eq!(missing(&exe), format!("{} is no regular file: make agent-signer install", path.display()));
    }

    /// Each word with its own exit code is its fault, and each fault has its exit; any other answer is `failed`.
    #[test]
    fn an_answer_is_taken_only_in_its_one_form() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("ai-env");
        std::fs::write(&exe, "").unwrap();
        let ask = |body: &str| {
            let helper = script(dir.path(), &format!("cat > /dev/null\n{body}"), 0o755);
            // Its first start, without a limit: macOS looks at a new file then, for seconds on a busy Mac.
            std::process::Command::new(helper).stdin(std::process::Stdio::null()).output().unwrap();
            Helper::beside(&exe).unwrap().public_key(b"blob").unwrap_err()
        };
        for ((word, code, fault), exit) in SignerFault::WORDS.into_iter().zip([1, 1, 3, 3, 1, 5]) {
            let line = format!(r#"{{"v":1,"ok":false,"error":"{word}","message":"why"}}"#);
            let e = ask(&format!("echo '{line}'; exit {code}"));
            assert_eq!((e.fault, e.message.as_str()), (fault, "why"));
            assert_eq!(e.into_cli("relay token mint").exit_code(), exit, "{word}");
            assert_eq!(ask(&format!("echo '{line}'; exit 0")).fault, SignerFault::Failed, "{word} with exit 0");
            assert_eq!(ask(&format!("echo '{line}'; exit 9")).fault, SignerFault::Failed, "{word} with exit 9");
        }
        assert_eq!([SignerFault::Cancelled, SignerFault::Timeout, SignerFault::KeyInvalid].map(SignerFault::outcome), ["cancelled", "timeout", "failed"]);
        for body in [
            "exit 0",
            "echo nothing",
            r#"echo '{"v":1,"ok":true}'"#,
            r#"echo '{"v":1,"ok":true,"public_key":"YWJj"}'"#,
            r#"echo '{"v":2,"ok":true,"public_key":"YWJj"}'"#,
            r#"echo '{"v":1,"ok":true,"public_key":"YWJj","signatures":[]}'"#,
            r#"echo '{"v":1,"ok":true,"public_key":"YWJj","more":1}'"#,
            r#"echo '{"v":1,"ok":false,"error":"other","message":"why"}'; exit 1"#,
        ] {
            let e = ask(body);
            assert_eq!(e.fault, SignerFault::Failed, "{body}: {e:?}");
        }
    }

    /// A helper that never answers is killed when its wait is over.
    #[test]
    fn a_mute_helper_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let (exe, pid) = (dir.path().join("ai-env"), dir.path().join("pid"));
        std::fs::write(&exe, "").unwrap();
        script(dir.path(), &format!("echo $$ > '{}'\nexec sleep 600", pid.display()), 0o755);
        // The wait is long enough for the script to start on a busy Mac, and the kill needs no second one.
        let e = Helper::beside(&exe).unwrap().run("sign", &serde_json::json!({}), Duration::from_secs(5)).map(|_| ()).unwrap_err();
        assert_eq!(e.fault, SignerFault::Timeout, "{e:?}");
        if let Ok(pid) = std::fs::read_to_string(&pid) {
            // SAFETY: signal 0 only asks whether the process is there.
            let alive = unsafe { libc::kill(pid.trim().parse().unwrap(), 0) } == 0;
            assert!(!alive, "the helper was killed and reaped");
        }
    }
}
