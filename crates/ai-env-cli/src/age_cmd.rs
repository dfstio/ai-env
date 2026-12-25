//! Subprocess driver for the `age` / `age-keygen` binaries.
//!
//! Invariants:
//! * No shell — ever. `Command` with explicit args, `--` before positionals,
//!   paths starting with `-` are rewritten to `./-…`.
//! * Plaintext and ciphertext travel through PIPES; decrypt-to-stdout uses
//!   `Stdio::inherit` so plaintext never enters ai-env's address space.
//! * EXACTLY ONE `-i` per decrypt invocation (age stable-sorts native
//!   identities ahead of plugin identities — a software recovery identity
//!   passed alongside the SE identity would silently bypass Touch ID).
//! * stderr is classified ONLY for exit 5 (plugin missing) and best-effort
//!   exit 3 (cancel). Never 4 or 6 — those are decided before age is spawned.
use crate::errors::{CliError, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub struct AgeTool {
    age: PathBuf,
    age_keygen: PathBuf,
    pub version: (u32, u32, u32),
}

/// First regular file named `name` in the `:`-separated `path` (also used by
/// the bridge doctor to note a PATH-only `ai-env-claude`).
pub fn find_in_path(name: &str, path: &str) -> Option<PathBuf> {
    std::env::split_paths(path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// PATH with Homebrew's bin appended if missing — age itself resolves
/// `age-plugin-se` from PATH, so the child must see it too.
pub fn effective_path() -> String {
    let path = std::env::var("PATH").unwrap_or_default();
    for brew in ["/opt/homebrew/bin", "/usr/local/bin"] {
        if !std::env::split_paths(&path).any(|p| p == Path::new(brew))
            && Path::new(brew).is_dir()
        {
            return format!("{path}:{brew}");
        }
    }
    path
}

/// `MAJOR.MINOR.PATCH` from the leading digits of each component, so a
/// pre-release or Go pseudo-version suffix (`1.4.1-rc.1`,
/// `v1.4.1-0.20261201000000-abcdef123456`) compares by its numbers: `None`
/// when the major or minor has none (`(devel)`), 0 for a patch without any.
fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let v = s.trim().trim_start_matches('v');
    let mut it = v.split('.').map(|p| p.split(|c: char| !c.is_ascii_digit()).next().unwrap_or(""));
    Some((
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next().and_then(|p| p.parse().ok()).unwrap_or(0),
    ))
}

/// The `VERSION` of a `…/NAME/VERSION/bin/NAME` path: a Homebrew keg, where
/// `bin/NAME` links to ([`AgeTool::plugin_se_version`]). A keg's `_N`
/// suffix (a Homebrew revision of the same release) is not part of it.
fn version_from_keg_path(path: &Path, name: &str) -> Option<(u32, u32, u32)> {
    let mut up = path.iter().rev().map(std::ffi::OsStr::to_str);
    let (file, bin, version, formula) = (up.next()??, up.next()??, up.next()??, up.next()??);
    if (file, bin, formula) != (name, "bin", name) {
        return None;
    }
    parse_version(version.split_once('_').map_or(version, |(release, _)| release))
}

/// Why `keygen` (with or without `--no-recovery`) stops (C1): from age 1.4.0
/// on, age-keygen makes post-quantum identities, which this ai-env cannot
/// hold as recovery identities yet, and new keys wait for its post-quantum
/// ones: a classic identity (`-pq=false`) would be a new X25519 key, and a
/// key made with `--no-recovery` a new classic P-256 one. Keys that exist,
/// and restoring one from its existing recovery identity, are not affected.
#[must_use]
pub fn pq_new_key_refusal() -> CliError {
    CliError::Msg(
        "age-keygen (age 1.4.0 and later) makes post-quantum identities \
         (AGE-SECRET-KEY-PQ-1…), which this ai-env cannot use as recovery identities yet, \
         so it makes no new key, with or without a recovery identity, until it has \
         post-quantum keys — nothing was created. Existing keys keep working, and so does \
         `ai-env keys restore NAME` with an existing recovery identity."
            .into(),
    )
}

/// Why `keys restore --new-recovery` stops (C1): for the reason of
/// [`pq_new_key_refusal`], no fresh recovery identity can replace one the
/// user suspects. Unlike that message it does not point to restoring with
/// the existing identity, and it says what that costs; it offers no stopgap.
#[must_use]
pub fn pq_new_recovery_refusal() -> CliError {
    CliError::Msg(
        "age-keygen (age 1.4.0 and later) makes post-quantum identities \
         (AGE-SECRET-KEY-PQ-1…): `--new-recovery` cannot make a fresh recovery identity \
         until this ai-env supports post-quantum keys — nothing was created. Restoring \
         instead with an identity you suspect seals every file to it again, so whoever \
         holds it can keep reading them until it is replaced."
            .into(),
    )
}

/// What `age` and `age-keygen` never inherit (S7): the credentials ai-env
/// itself handles. `creds setup-token --from-env` reads the setup-token from
/// this process's environment, and a decrypt (age-plugin-se and its Touch ID
/// dialog with it) may wait a minute; neither tool has any use for a
/// credential, and a same-uid reader of their environment would find it.
/// The stack's Pulumi passphrase too (A39): whatever runs under `ai-env run
/// -f` of its sealed file (make's deploy targets) holds it, and an `ai-env`
/// started there may still decrypt (`ai-env as ops`, a VM's runtime key).
pub const CHILD_ENV_REMOVED: [&str; 7] = ["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "PULUMI_CONFIG_PASSPHRASE", "PULUMI_CONFIG_PASSPHRASE_FILE"];

/// `program` (age or age-keygen) as every call here starts it: PATH with
/// Homebrew's bin, so age finds its plugin, and none of [`CHILD_ENV_REMOVED`].
/// The rest of the environment is inherited, as the plugin's dialog needs.
/// Crate-wide, so a tool of the age family started elsewhere (the ceremony's
/// `age-plugin-se keygen`) can be started the same way.
pub(crate) fn tool_cmd(program: &Path) -> Command {
    let mut c = Command::new(program);
    c.env("PATH", effective_path());
    for name in CHILD_ENV_REMOVED {
        c.env_remove(name);
    }
    c
}

/// `age --version`, the probe's check.
fn version_cmd(age: &Path) -> Command {
    let mut c = tool_cmd(age);
    c.arg("--version");
    c
}

/// Rewrite a leading-dash path so it can never be parsed as a flag.
fn safe_path(p: &Path) -> PathBuf {
    if p.to_string_lossy().starts_with('-') {
        Path::new(".").join(p)
    } else {
        p.to_path_buf()
    }
}

impl AgeTool {
    pub fn probe() -> Result<Self> {
        let path = effective_path();
        let age = find_in_path("age", &path).ok_or_else(|| {
            CliError::AuthUnavailable(
                "the `age` binary is not installed — run: brew install age".into(),
            )
        })?;
        let age_keygen = find_in_path("age-keygen", &path).ok_or_else(|| {
            CliError::AuthUnavailable(
                "`age-keygen` is not installed — run: brew install age".into(),
            )
        })?;
        let out = version_cmd(&age)
            .output()
            .map_err(|e| CliError::Msg(format!("cannot run age: {e}")))?;
        let version_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let version = parse_version(&version_str)
            .ok_or_else(|| CliError::Msg(format!("cannot parse age version {version_str:?}")))?;
        if version < (1, 3, 0) {
            return Err(CliError::Msg(format!(
                "age {version_str} is too old — ai-env needs >= 1.3.0 for tagged recipients \
                 (brew upgrade age)"
            )));
        }
        Ok(Self { age, age_keygen, version })
    }

    /// An `AgeTool` aimed at explicit binaries, for tests that must not depend
    /// on `PATH` (no `probe()`, so no version check and no race with another
    /// test's environment). Only `bridge::unseal`'s tests use it, so it does
    /// not exist in the shim-only world, where it would be dead code.
    #[cfg(all(test, feature = "bridge"))]
    pub(crate) fn for_tests(age: PathBuf, age_keygen: PathBuf, version: (u32, u32, u32)) -> Self {
        Self { age, age_keygen, version }
    }

    #[must_use]
    pub fn plugin_se_available(&self) -> bool {
        find_in_path("age-plugin-se", &effective_path()).is_some()
    }

    /// The installed age-plugin-se's version, read from where Homebrew keeps
    /// it (`bin/age-plugin-se` links to `…/age-plugin-se/VERSION/bin/…`), so
    /// the doctor compares it without starting the plugin. `None` when the
    /// plugin is missing or was installed some other way.
    #[must_use]
    pub fn plugin_se_version(&self) -> Option<(u32, u32, u32)> {
        let found = find_in_path("age-plugin-se", &effective_path())?;
        version_from_keg_path(&std::fs::canonicalize(found).ok()?, "age-plugin-se")
    }

    /// Does this age's age-keygen make post-quantum identities by default
    /// (`AGE-SECRET-KEY-PQ-1…` for an `age1pq1…` recipient: age 1.4.0 and
    /// later)? Then no new key is made ([`pq_new_key_refusal`]).
    #[must_use]
    pub fn keygen_makes_pq(&self) -> bool {
        self.version >= (1, 4, 0)
    }

    /// The `age` binary this tool runs (S7: the touchid-gui probe runs it
    /// detached itself, as S8's prewarm will).
    #[must_use]
    pub fn age_path(&self) -> &Path {
        &self.age
    }

    fn cmd(&self) -> Command {
        tool_cmd(&self.age)
    }

    /// Encrypt via `age -R recipients.txt` (native tag support — no plugin,
    /// no prompt). Returns the binary ciphertext.
    pub fn encrypt(&self, recipients_file: &Path, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut child = self
            .cmd()
            .arg("-e")
            .arg("-R")
            .arg(safe_path(recipients_file))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CliError::Msg(format!("cannot spawn age: {e}")))?;
        // Feed stdin from a thread while wait_with_output drains stdout —
        // a same-thread write_all would deadlock once either side outgrows
        // the 64 KiB pipe buffer.
        let stdin = child.stdin.take().expect("piped stdin");
        let payload = Zeroizing::new(plaintext.to_vec());
        let writer = std::thread::spawn(move || {
            let mut stdin = stdin;
            let _ = stdin.write_all(&payload);
        });
        let out = child.wait_with_output()?;
        let _ = writer.join();
        if !out.status.success() {
            return Err(classify_failure(&out.stderr, "encryption"));
        }
        Ok(out.stdout)
    }

    /// Encrypt via `age -R recipients.txt`, with the PLAINTEXT STREAMED by
    /// the caller directly into age's stdin — used by `edit`'s save path so
    /// at most one unsealed value exists at a time (never a whole-file
    /// plaintext buffer). stdout/stderr are drained on threads (the inverse
    /// of `encrypt`'s threaded-stdin pattern, same 64 KiB pipe-deadlock
    /// rationale). Returns the binary ciphertext.
    pub fn encrypt_streaming(
        &self,
        recipients_file: &Path,
        write_plaintext: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let mut child = self
            .cmd()
            .arg("-e")
            .arg("-R")
            .arg(safe_path(recipients_file))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CliError::Msg(format!("cannot spawn age: {e}")))?;

        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        let out_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            use std::io::Read as _;
            let _ = stdout.read_to_end(&mut buf);
            buf
        });
        let err_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            use std::io::Read as _;
            let _ = stderr.read_to_end(&mut buf);
            buf
        });

        let mut stdin = child.stdin.take().expect("piped stdin");
        let write_result = write_plaintext(&mut stdin);
        drop(stdin); // EOF to age

        let ciphertext = out_thread.join().unwrap_or_default();
        let errtext = err_thread.join().unwrap_or_default();
        let status = child.wait()?;
        if let Err(e) = write_result {
            // The writer usually fails BECAUSE age died (broken pipe) — age's
            // own stderr is the actionable message, not "broken pipe"
            // (audit fix 21).
            if !errtext.is_empty() {
                return Err(classify_failure(&errtext, "encryption"));
            }
            return Err(e);
        }
        if !status.success() {
            return Err(classify_failure(&errtext, "encryption"));
        }
        Ok(ciphertext)
    }

    /// Decrypt with EXACTLY ONE identity file, capturing plaintext in memory
    /// (for `run`). Touch ID fires here for policy-protected SE identities.
    pub fn decrypt_to_bytes(
        &self,
        identity: &Path,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let out = self.run_decrypt(identity, ciphertext, Stdio::piped())?;
        Ok(Zeroizing::new(out))
    }

    /// [`Self::decrypt_to_bytes`] with the child in its OWN process group, so
    /// `kill` can end it and the Touch ID dialog it is waiting on (S7: an
    /// unseal has a deadline, and `ai-env` must be able to give up on one).
    /// The group takes `age-plugin-se` — the process that actually holds the
    /// dialog — down with age itself.
    ///
    /// The classic paths keep their behaviour: only this one detaches the child
    /// from the caller's group, which also means a terminal Ctrl-C no longer
    /// reaches age by itself, so every caller owns those signals for the length
    /// of the unseal and calls [`AgeKill::kill_group`] when it gives up.
    pub fn decrypt_to_bytes_killable(
        &self,
        identity: &Path,
        ciphertext: &[u8],
        kill: &AgeKill,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let out = self.run_decrypt_with(identity, ciphertext, Stdio::piped(), Some(kill))?;
        Ok(Zeroizing::new(out))
    }

    /// Decrypt with EXACTLY ONE identity file, plaintext flowing straight to
    /// our stdout (never through ai-env's memory) — for `show`.
    pub fn decrypt_to_stdout(&self, identity: &Path, ciphertext: &[u8]) -> Result<()> {
        self.run_decrypt(identity, ciphertext, Stdio::inherit())?;
        Ok(())
    }

    fn run_decrypt(
        &self,
        identity: &Path,
        ciphertext: &[u8],
        stdout: Stdio,
    ) -> Result<Vec<u8>> {
        self.run_decrypt_with(identity, ciphertext, stdout, None)
    }

    /// `run_decrypt`, optionally with the child in its own process group and
    /// registered with `kill` ([`Self::decrypt_to_bytes_killable`]).
    fn run_decrypt_with(
        &self,
        identity: &Path,
        ciphertext: &[u8],
        stdout: Stdio,
        kill: Option<&AgeKill>,
    ) -> Result<Vec<u8>> {
        let mut cmd = self.cmd();
        cmd.arg("-d")
            .arg("-i")
            .arg(safe_path(identity)) // the ONLY -i, by construction
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(Stdio::piped());
        #[cfg(unix)]
        if kill.is_some() {
            use std::os::unix::process::CommandExt as _;
            // Its own group, so one signal reaches age and the plugin holding the dialog.
            cmd.process_group(0);
        }
        // A job given up before its child exists spawns nothing (and so shows no dialog).
        if kill.is_some_and(AgeKill::cancelled) {
            return Err(CliError::Cancelled);
        }
        let mut child = cmd.spawn().map_err(|e| CliError::Msg(format!("cannot spawn age: {e}")))?;
        // Threaded stdin write — see encrypt() for the deadlock rationale.
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout_pipe = child.stdout.take();
        let payload = ciphertext.to_vec();
        let writer = std::thread::spawn(move || {
            let mut stdin = stdin;
            let _ = stdin.write_all(&payload);
        });
        let mut stderr = child.stderr.take().expect("piped stderr");
        let err_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            use std::io::Read as _;
            let _ = stderr.read_to_end(&mut buf);
            buf
        });
        // Hand the child over BEFORE draining stdout: that drain is where a Touch ID prompt is waited
        // on, so `kill` must be able to reach the child throughout it (S7).
        let holder = Holder::from(kill);
        holder.adopt(child);

        // Drain stdout OURSELVES into a buffer pre-reserved to the ciphertext
        // size: decrypted output is always smaller, so the Vec NEVER
        // reallocates — `read_to_end`'s geometric growth would strew partial
        // plaintext copies across the heap (audit fix 6). The read chunk is
        // wiped after the loop.
        let plaintext = match stdout_pipe {
            Some(mut out_pipe) => {
                use std::io::Read as _;
                let mut out = Vec::with_capacity(ciphertext.len().max(64));
                let mut chunk = [0u8; 8192];
                let read_result = loop {
                    match out_pipe.read(&mut chunk) {
                        Ok(0) => break Ok(()),
                        Ok(n) => {
                            if out.len() + n > out.capacity() {
                                break Err(CliError::Msg(
                                    "decrypted output larger than ciphertext — refusing".into(),
                                ));
                            }
                            out.extend_from_slice(&chunk[..n]);
                        }
                        Err(e) => break Err(e.into()),
                    }
                };
                // SAFETY: chunk is a live local buffer; volatile wipe.
                unsafe { memsec::memzero(chunk.as_mut_ptr(), chunk.len()) };
                read_result.map(|()| out)
            }
            None => Ok(Vec::new()), // stdout inherited (show): nothing to capture
        };

        let _ = writer.join();
        let errtext = err_thread.join().unwrap_or_default();
        let status = holder.wait()?;
        if !status.success() {
            if let Ok(mut leaked) = plaintext {
                use zeroize::Zeroize as _;
                leaked.zeroize();
            }
            return Err(classify_failure(&errtext, "decryption"));
        }
        plaintext
    }

    /// `age-keygen`: a fresh X25519 identity. Returns (secret identity line,
    /// public recipient). The secret only ever lives in `Zeroizing` buffers.
    ///
    /// Refused with the caller's `refusal` ([`pq_new_key_refusal`],
    /// [`pq_new_recovery_refusal`]) from age 1.4.0 on, before age-keygen
    /// runs: its identities are post-quantum. An age-keygen that prints one
    /// anyway (newer than the age the probe asked) is refused by that line.
    /// Both ceremonies call this before anything exists.
    pub fn keygen_x25519(&self, refusal: fn() -> CliError) -> Result<(Zeroizing<String>, String)> {
        if self.keygen_makes_pq() {
            return Err(refusal());
        }
        let out = tool_cmd(&self.age_keygen)
            .output()
            .map_err(|e| CliError::Msg(format!("cannot run age-keygen: {e}")))?;
        // The identity: wiped on every way out of here.
        let stdout = Zeroizing::new(out.stdout);
        if !out.status.success() {
            return Err(CliError::Msg(format!(
                "age-keygen failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let text = Zeroizing::new(String::from_utf8_lossy(&stdout).into_owned());
        if text.lines().any(|l| l.starts_with("AGE-SECRET-KEY-PQ-1")) {
            return Err(refusal());
        }
        // "Public key: age1…" on stderr; "# public key: age1…" in the file text.
        let recipient = String::from_utf8_lossy(&out.stderr)
            .lines()
            .chain(text.lines())
            .find_map(|l| l.split("ublic key:").nth(1))
            .map(|s| s.trim().to_string())
            .filter(|s| s.starts_with("age1"))
            .ok_or_else(|| CliError::Msg("age-keygen output missing public key".into()))?;
        let secret = text
            .lines()
            .find(|l| l.starts_with("AGE-SECRET-KEY-1"))
            .map(|l| Zeroizing::new(l.to_string()))
            .ok_or_else(|| CliError::Msg("age-keygen output missing secret key".into()))?;
        Ok((secret, recipient))
    }

    /// `age-keygen -y`: identity line -> recipient, fed through a PIPE (the
    /// identity never touches disk).
    pub fn identity_to_recipient(&self, identity_line: &str) -> Result<String> {
        let mut child = tool_cmd(&self.age_keygen)
            .arg("-y") // with no INPUT, age-keygen -y reads the identity from stdin
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CliError::Msg(format!("cannot run age-keygen -y: {e}")))?;
        {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin.write_all(identity_line.as_bytes())?;
            stdin.write_all(b"\n")?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(CliError::Msg(
                "that does not look like a valid AGE-SECRET-KEY identity".into(),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// Decrypt with an identity provided as a STRING (recovery flow) without
    /// writing it to disk: the identity is streamed into age through an
    /// anonymous pipe exposed as /dev/fd/N.
    pub fn decrypt_with_identity_string(
        &self,
        identity_line: &str,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (fifo_dir, fifo_path) = make_fifo()?;
        let identity = Zeroizing::new(format!("{identity_line}\n"));
        let writer = {
            let path = fifo_path.clone();
            std::thread::spawn(move || {
                // Opens block until age opens the read end.
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&path) {
                    let _ = f.write_all(identity.as_bytes());
                }
            })
        };
        let result = self.run_decrypt(&fifo_path, ciphertext, Stdio::piped());
        // If age exited without ever opening the FIFO (bad ciphertext, early
        // error), the writer thread may still be blocked in open(2). Open the
        // read end non-blocking to release it, and HOLD the fd until the
        // writer is joined — closing it immediately would re-strand a writer
        // that only reaches open(2) after our close (join would then hang).
        #[cfg(unix)]
        let _unblock: Option<std::fs::File> = if writer.is_finished() {
            None
        } else {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo_path)
                .ok()
        };
        let _ = writer.join();
        let _ = std::fs::remove_file(&fifo_path);
        drop(fifo_dir);
        result.map(Zeroizing::new)
    }
}

/// The handle that ends one [`AgeTool::decrypt_to_bytes_killable`] early: the
/// decrypting child runs in its own process group, and [`Self::kill_group`]
/// signals that group, so `age` and the `age-plugin-se` process holding the
/// Touch ID dialog go together (S7).
///
/// The child is reaped and signalled under the same lock — `killpg` runs with
/// the lock held, and the waiter can only reap while holding it — so a pid the
/// kernel has already recycled can never be signalled. The waiter polls
/// `try_wait` (never blocking in `wait` with the lock held, which would deadlock
/// against a concurrent kill) and takes the child out as it reaps it.
///
/// A kill that arrives before there is a child is remembered (`cancelled`):
/// the decrypt then never spawns, or is killed the moment it is adopted, so no
/// dialog appears that nobody waits for.
#[derive(Debug, Default)]
pub struct AgeKill {
    /// Shared with a SIGKILL step [`Self::kill_group`] hands to a thread of its own.
    state: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>,
    cancelled: std::sync::atomic::AtomicBool,
}

/// How long [`AgeKill::kill_group`] gives the group to end on SIGTERM before
/// SIGKILL.
const KILL_AFTER_TERM: std::time::Duration = std::time::Duration::from_millis(500);
/// How often the waiter asks whether the child has exited (and
/// [`AgeKill::kill_group`] whether the waiter has reaped it).
const REAP_POLL: std::time::Duration = std::time::Duration::from_millis(20);

impl AgeKill {
    #[must_use]
    pub fn new() -> AgeKill {
        AgeKill::default()
    }

    /// Take `child` over, so [`Self::kill_group`] can reach it from any thread.
    /// Called before the caller starts waiting on the child's output, which is
    /// where a Touch ID prompt is waited on.
    fn adopt(&self, child: std::process::Child) {
        let mut slot = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(child);
        // A kill between the caller's `cancelled()` check and here: end the child now, nobody wants its answer.
        // Checked under the lock, after the child is in place, so a concurrent `kill_group` either sees the child
        // or has already set the flag this reads.
        if self.cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            #[cfg(unix)]
            if let Some(c) = slot.as_ref() {
                // SAFETY: a plain libc call on our own unreaped child's group, under the lock.
                unsafe { libc::killpg(i32::try_from(c.id()).unwrap_or(0), libc::SIGKILL) };
            }
        }
    }

    /// Has [`Self::kill_group`] been called? The decrypt checks it before
    /// spawning, so a job given up before its child exists spawns nothing.
    #[must_use]
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Wait for the adopted child and return its status. Polls rather than
    /// blocking, so the lock is free between tries and a concurrent
    /// [`Self::kill_group`] can never deadlock against it.
    fn wait(&self) -> Result<std::process::ExitStatus> {
        loop {
            {
                let mut slot = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(c) = slot.as_mut() else {
                    return Err(CliError::Msg("age: the decrypting child was taken away".into()));
                };
                if let Some(status) = c.try_wait()? {
                    // Reaped: drop the handle under the same lock, so no later kill can signal its pid.
                    *slot = None;
                    return Ok(status);
                }
            }
            std::thread::sleep(REAP_POLL);
        }
    }

    /// End the decrypt now: SIGTERM to the child's process group, then SIGKILL
    /// after [`KILL_AFTER_TERM`] if anything is still there. Doing nothing when
    /// the child has already been reaped, and returning as soon as the waiter
    /// reaped it after the TERM (asked every [`REAP_POLL`]): a group that ends
    /// on its TERM costs the caller tens of ms, never the whole wait (S8: the
    /// remote session drops a pending unseal on the pump's only runtime
    /// thread). S9 (F7): called within a Tokio runtime's context (a runtime
    /// thread, or the blocking pool's, where `UnsealJob::wait_or`'s deadline
    /// runs) it returns once the TERM is sent, the rest of the ladder (that
    /// wait, the SIGKILL) on a thread of its own that the process joins
    /// before it exits ([`join_kills`]), so a group that ignores its TERM no
    /// longer holds the runtime 500 ms; a caller outside any runtime
    /// (local-scratch's `await_unseal`, a plain thread) still returns once
    /// the ladder is over. Safe to call more than once, and from any thread.
    pub fn kill_group(&self) {
        // First, so a child adopted after this point is killed by `adopt` itself.
        self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        #[cfg(unix)]
        {
            if !signal_group(&self.state, libc::SIGTERM) {
                return;
            }
            let until = std::time::Instant::now() + KILL_AFTER_TERM;
            if tokio::runtime::Handle::try_current().is_ok() {
                let state = std::sync::Arc::clone(&self.state);
                if let Ok(step) = std::thread::Builder::new().name("age kill".into()).spawn(move || kill_after_term(&state, until)) {
                    keep_kill(step);
                    return;
                }
            }
            kill_after_term(&self.state, until);
        }
    }

    /// Is a decrypt running right now (for tests and the countdown)?
    #[must_use]
    pub fn running(&self) -> bool {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some()
    }
}

/// [`AgeKill::kill_group`]'s ladder past its TERM: until the waiter reaped
/// the child (asked every [`REAP_POLL`]) or `until`, then the SIGKILL, which
/// finds no child once it was reaped, as it always did.
#[cfg(unix)]
fn kill_after_term(state: &std::sync::Mutex<Option<std::process::Child>>, until: std::time::Instant) {
    while state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some() && std::time::Instant::now() < until {
        std::thread::sleep(REAP_POLL);
    }
    signal_group(state, libc::SIGKILL);
}

/// Send `sig` to the unreaped child's process group (its pid, as
/// `process_group(0)` made it the leader) WITH THE LOCK HELD, so it cannot be
/// reaped — and its pid recycled — between the lookup and the signal. Even a
/// leader that has exited keeps the group id reserved while it is a zombie,
/// so the plugin it leaves behind is still reached. `false` when there is no
/// unreaped child.
#[cfg(unix)]
fn signal_group(state: &std::sync::Mutex<Option<std::process::Child>>, sig: i32) -> bool {
    let slot = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(pgid) = slot.as_ref().map(|c| i32::try_from(c.id()).unwrap_or(0)).filter(|p| *p > 0) else {
        return false;
    };
    // SAFETY: a plain libc call on our own child's group, which cannot be reaped while we hold the lock.
    unsafe { libc::killpg(pgid, sig) };
    true
}

/// The SIGKILL steps [`AgeKill::kill_group`] handed to a thread of their own,
/// until the process joins them ([`join_kills`]).
#[cfg(unix)]
static KILLS: std::sync::Mutex<Vec<std::thread::JoinHandle<()>>> = std::sync::Mutex::new(Vec::new());

/// Keep `step`, a SIGKILL step's thread, for [`join_kills`], which the first
/// one kept registers to run at the process's exit (`atexit`: a return from
/// `main` and `process::exit` alike, the wrapper's included).
#[cfg(unix)]
fn keep_kill(step: std::thread::JoinHandle<()>) {
    static AT_EXIT: std::sync::Once = std::sync::Once::new();
    AT_EXIT.call_once(|| {
        // SAFETY: a plain libc call registering an `extern "C" fn()` that cannot unwind.
        unsafe { libc::atexit(join_kills_at_exit) };
    });
    KILLS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(step);
}

#[cfg(unix)]
extern "C" fn join_kills_at_exit() {
    join_kills();
}

/// Join every SIGKILL step [`AgeKill::kill_group`] handed to a thread of its
/// own, each over within [`KILL_AFTER_TERM`] of its TERM: run at the
/// process's exit, so no decrypt group that ignored its TERM outlives the
/// process that asked for its dialog.
#[cfg(unix)]
pub fn join_kills() {
    let steps = std::mem::take(&mut *KILLS.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    for step in steps {
        let _ = step.join();
    }
}

/// Either the caller's [`AgeKill`] or a private one, so one code path serves
/// both the killable decrypt and the classic ones: the child always lives in a
/// holder, and only the killable form hands that holder out.
enum Holder<'a> {
    Shared(&'a AgeKill),
    Local(AgeKill),
}

impl Holder<'_> {
    fn get(&self) -> &AgeKill {
        match self {
            Holder::Shared(k) => k,
            Holder::Local(k) => k,
        }
    }

    fn adopt(&self, child: std::process::Child) {
        self.get().adopt(child);
    }

    fn wait(&self) -> Result<std::process::ExitStatus> {
        self.get().wait()
    }
}

impl<'a> From<Option<&'a AgeKill>> for Holder<'a> {
    fn from(kill: Option<&'a AgeKill>) -> Holder<'a> {
        match kill {
            Some(k) => Holder::Shared(k),
            None => Holder::Local(AgeKill::new()),
        }
    }
}

/// A FIFO in a fresh 0700 temp dir: the identity travels through a kernel
/// pipe buffer, never through disk blocks.
fn make_fifo() -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::Builder::new()
        .prefix("ai-env-")
        .tempdir()
        .map_err(|e| CliError::Msg(format!("cannot create temp dir: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    let path = dir.path().join("identity.fifo");
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| CliError::Msg("bad temp path".into()))?;
    // SAFETY: plain libc call with a valid NUL-terminated path; no aliasing.
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    if rc != 0 {
        return Err(CliError::Msg("cannot create FIFO for identity transfer".into()));
    }
    Ok((dir, path))
}

/// Map an age failure to an exit class. ONLY 5 (plugin missing) and
/// best-effort 3 (cancel) may come from stderr — see errors.rs.
fn classify_failure(stderr: &[u8], what: &str) -> CliError {
    let text = String::from_utf8_lossy(stderr);
    if text.contains("plugin not found") || text.contains("awesome#plugins") {
        return CliError::AuthUnavailable(
            "age-plugin-se is not installed — run: brew install age-plugin-se".into(),
        );
    }
    let lower = text.to_lowercase();
    if lower.contains("cancel") || text.contains("-128") {
        return CliError::Cancelled;
    }
    let detail: String = text
        .lines()
        .filter(|l| l.starts_with("age: error:"))
        .collect::<Vec<_>>()
        .join("; ");
    CliError::Msg(format!(
        "age {what} failed: {}",
        if detail.is_empty() { text.trim().to_string() } else { detail }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::temp_values::{anthropic_token, aws_key_id, aws_secret, temp_secret};

    /// The builders every call here starts `age` and `age-keygen` with (S7):
    /// each removes the credentials ai-env handles, whatever this process's
    /// environment holds; PATH is set, everything else inherited (the plugin
    /// inherits age's). The calls themselves are held to it by
    /// `no_call_that_starts_age_or_age_keygen_hands_it_a_credential`.
    #[test]
    fn age_and_age_keygen_never_inherit_a_credential() {
        let tool = AgeTool { age: "/bin/sh".into(), age_keygen: "/bin/sh".into(), version: (1, 3, 2) };
        for (what, cmd) in [("age", tool.cmd()), ("age --version", version_cmd(&tool.age)), ("age-keygen", tool_cmd(&tool.age_keygen))] {
            let envs: Vec<(String, Option<String>)> = cmd.get_envs().map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned()))).collect();
            for name in CHILD_ENV_REMOVED {
                assert!(envs.iter().any(|(k, v)| k == name && v.is_none()), "{what} would inherit {name}");
            }
            assert!(envs.iter().any(|(k, v)| k == "PATH" && v.is_some()), "{what}: PATH is set");
            assert_eq!(envs.len(), CHILD_ENV_REMOVED.len() + 1, "{what}: nothing else is changed");
        }
        assert!(version_cmd(&tool.age).get_args().eq(["--version"]), "the probe asks the version only");
        // A39: the stack's passphrase, which make's deploy targets unseal into their run, is one of them, either way.
        assert!(["PULUMI_CONFIG_PASSPHRASE", "PULUMI_CONFIG_PASSPHRASE_FILE"].iter().all(|n| CHILD_ENV_REMOVED.contains(n)), "{CHILD_ENV_REMOVED:?}");
    }

    /// Set only in the environment of the call-site test's child half: the
    /// directory of its fakes, their log and its files.
    const CALL_SITES_DIR: &str = "AI_ENV_TEST_AGE_CALL_SITES";

    /// F28: no call here that starts `age` or `age-keygen` hands it a
    /// credential ai-env handles, whatever ai-env's own environment holds:
    /// the version probe, both encrypts, the four decrypts (to memory,
    /// killable, to stdout, with an identity string) and age-keygen's two.
    /// The test runs itself again as its child half, whose environment holds
    /// a dummy for each of [`CHILD_ENV_REMOVED`] (made per run) and whose PATH
    /// finds logging fakes first: each logs which of those it sees set (never
    /// a value), then answers as the tool would. The child makes every call;
    /// this half reads the log: every call is in it, none saw a variable, and
    /// no dummy is in the log, the child's output or any file it left.
    #[test]
    fn no_call_that_starts_age_or_age_keygen_hands_it_a_credential() {
        use std::os::unix::fs::PermissionsExt as _;
        if let Some(dir) = std::env::var_os(CALL_SITES_DIR) {
            every_call_site(Path::new(&dir));
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let (bin, log) = (d.path().join("bin"), d.path().join("env.log"));
        std::fs::create_dir_all(&bin).unwrap();
        // Stand-ins made per run (tests/common/age_material.rs): the fakes check no key, only these shapes.
        let (recipient, identity) = (crate::age_material::x25519_recipient(), crate::age_material::stand_in_identity("AGE-SECRET-KEY-1"));
        std::fs::write(d.path().join("recipients.txt"), format!("{recipient}\n")).unwrap();
        std::fs::write(d.path().join("identity.txt"), format!("# public key: {recipient}\n{identity}\n")).unwrap();
        // Which of the variables the tool sees set, by name: `NAME=set` or `NAME=`.
        let seen: Vec<String> = CHILD_ENV_REMOVED.iter().map(|n| format!("{n}=${{{n}+set}}")).collect();
        let logged = |tool: &str| format!("printf '%s %s %s\\n' {tool} \"${{1:-none}}\" \"{}\" >> '{}'", seen.join(" "), log.display());
        let fake_age = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fakes/age.sh");
        let scripts = [
            ("age", format!("#!/bin/sh\n{}\nexec /bin/sh '{fake_age}' \"$@\"\n", logged("age"))),
            (
                "age-keygen",
                format!(
                    "#!/bin/sh\n{}\nif [ \"${{1:-}}\" = -y ]; then cat >/dev/null; echo '{recipient}'; exit 0; fi\necho 'Public key: {recipient}' >&2\nprintf '# created: 2026-10-08T00:00:00Z\\n# public key: {recipient}\\n{identity}\\n'\n",
                    logged("age-keygen")
                ),
            ),
        ];
        for (name, text) in scripts {
            std::fs::write(bin.join(name), text).unwrap();
            std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // The dummies the child's environment holds, in the list's order: a setup-token, an API key, a runtime key, a
        // session token, and the stack's passphrase and a passphrase file's path.
        let dummies = [anthropic_token("oat01", 84), anthropic_token("api03", 84), aws_key_id(), aws_secret(), temp_secret("session"), temp_secret("passphrase"), format!("/nonexistent/{}", temp_secret("passphrase"))];
        let name = format!("{}::no_call_that_starts_age_or_age_keygen_hands_it_a_credential", module_path!().split_once("::").map_or("", |(_, m)| m));
        let (out_path, err_path) = (d.path().join("child.out"), d.path().join("child.err"));
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", name.as_str(), "--test-threads=1"]).env(CALL_SITES_DIR, d.path()).env("PATH", format!("{}:/usr/bin:/bin", bin.display()));
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("FAKE_") {
                cmd.env_remove(&k);
            }
        }
        for (var, value) in CHILD_ENV_REMOVED.iter().zip(&dummies) {
            cmd.env(var, value);
        }
        let mut child = cmd.stdin(Stdio::null()).stdout(std::fs::File::create(&out_path).unwrap()).stderr(std::fs::File::create(&err_path).unwrap()).spawn().unwrap();
        let t = std::time::Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if t.elapsed() > std::time::Duration::from_secs(60) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child half ran past 60 s");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let (out, err) = (std::fs::read_to_string(&out_path).unwrap_or_default(), std::fs::read_to_string(&err_path).unwrap_or_default());
        // Every file the child left (its log, its output), and its fakes: none holds a dummy.
        let mut files = vec![d.path().to_path_buf()];
        while let Some(p) = files.pop() {
            if p.is_dir() {
                files.extend(std::fs::read_dir(&p).unwrap().flatten().map(|e| e.path()));
            } else if let Ok(bytes) = std::fs::read(&p) {
                for (var, value) in CHILD_ENV_REMOVED.iter().zip(&dummies) {
                    assert!(!bytes.windows(value.len()).any(|w| w == value.as_bytes()), "{} holds {var}'s dummy ({} bytes)", p.display(), value.len());
                }
            }
        }
        assert!(status.success(), "the child half failed ({status}): {out}\n{err}");
        assert!(out.contains("1 passed"), "the child half ran the calls: {out}");
        let lines: Vec<String> = std::fs::read_to_string(&log).unwrap_or_default().lines().map(str::to_string).collect();
        let calls = |tool: &str, first: &str| lines.iter().filter(|l| l.starts_with(&format!("{tool} {first} "))).count();
        assert_eq!(
            [calls("age", "--version"), calls("age", "-e"), calls("age", "-d"), calls("age-keygen", "none"), calls("age-keygen", "-y")],
            [1, 2, 4, 1, 1],
            "the probe, both encrypts, the four decrypts, age-keygen and age-keygen -y: {lines:?}"
        );
        assert_eq!(lines.len(), 9, "{lines:?}");
        assert!(lines.iter().all(|l| !l.contains("=set")), "a call saw a credential set: {lines:?}");
    }

    /// The call-site test's child half: every call here that starts `age` or
    /// `age-keygen`, against the fakes and files in `dir`, each checked to
    /// answer as the tool does.
    fn every_call_site(dir: &Path) {
        let tool = AgeTool::probe().unwrap_or_else(|e| panic!("probe: {e}"));
        let (recipients, identity) = (dir.join("recipients.txt"), dir.join("identity.txt"));
        let plain: &[u8] = b"the F28 call sites' plaintext";
        let sealed = tool.encrypt(&recipients, plain).unwrap_or_else(|e| panic!("encrypt: {e}"));
        let streamed = tool.encrypt_streaming(&recipients, |w| Ok(w.write_all(plain)?)).unwrap_or_else(|e| panic!("encrypt_streaming: {e}"));
        assert!(tool.decrypt_to_bytes(&identity, &sealed).unwrap_or_else(|e| panic!("decrypt_to_bytes: {e}")).as_slice() == plain);
        assert!(tool.decrypt_to_bytes_killable(&identity, &streamed, &AgeKill::new()).unwrap_or_else(|e| panic!("decrypt_to_bytes_killable: {e}")).as_slice() == plain);
        tool.decrypt_to_stdout(&identity, &sealed).unwrap_or_else(|e| panic!("decrypt_to_stdout: {e}"));
        let line = std::fs::read_to_string(&identity).unwrap().lines().next_back().unwrap_or_default().to_string();
        assert!(tool.decrypt_with_identity_string(&line, &sealed).unwrap_or_else(|e| panic!("decrypt_with_identity_string: {e}")).as_slice() == plain);
        let (secret, recipient) = tool.keygen_x25519(pq_new_key_refusal).unwrap_or_else(|e| panic!("keygen_x25519: {e}"));
        assert_eq!(tool.identity_to_recipient(&secret).unwrap_or_else(|e| panic!("identity_to_recipient: {e}")), recipient);
    }

    /// S9 (F7): on an async runtime's thread `kill_group` returns once its
    /// TERM is sent, even to a group that ignores it (a shell that traps it
    /// away, its `sleep` too): the SIGKILL comes at the bound from a thread
    /// of its own, which `join_kills` (the process's exit) waits for, and the
    /// decrypt's waiter then reaps the child the KILL ended.
    #[cfg(unix)]
    #[test]
    fn kill_group_on_a_runtime_thread_hands_its_kill_to_a_thread_the_exit_joins() {
        use std::io::BufRead as _;
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
        use std::time::{Duration, Instant};
        // For what must happen: only a failing test waits this long.
        const MUST_HAPPEN: Duration = Duration::from_secs(120);
        assert_eq!(KILL_AFTER_TERM, Duration::from_millis(500), "the most a caller outside any runtime is held");
        let kill = std::sync::Arc::new(AgeKill::new());
        let mut child = Command::new("/bin/sh").args(["-c", "trap '' TERM; echo ready; while :; do sleep 1; done"]).process_group(0).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready).unwrap();
        assert_eq!(ready, "ready\n", "the shell ignores TERM from here");
        kill.adopt(child);
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::sync::Arc::clone(&kill);
        std::thread::spawn(move || {
            let _ = tx.send(waiter.wait());
        });
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // Before the TERM: the step returns no earlier than its bound, which starts after the TERM.
        let term = Instant::now();
        let held = rt.block_on(async {
            let t = Instant::now();
            kill.kill_group();
            t.elapsed()
        });
        // Holding the thread for the SIGKILL step costs KILL_AFTER_TERM at least (this group ignores its TERM); the
        // hand-off returns at once, though a loaded gate has seen it take over 200 ms (S10 I1, S11 final gate).
        assert!(held < KILL_AFTER_TERM, "kill_group held the runtime's thread {held:?}");
        let t = Instant::now();
        join_kills();
        let (joined, since_term) = (t.elapsed(), term.elapsed());
        assert!(since_term >= KILL_AFTER_TERM, "join_kills waited for the SIGKILL step, at its bound: {since_term:?} after the TERM");
        // Ten times the step's bound: an end later than that is a longer step, not a slow machine.
        assert!(joined < KILL_AFTER_TERM * 10, "join_kills: {joined:?}");
        let status = rx.recv_timeout(MUST_HAPPEN).expect("reaped once the KILL came").expect("the waiter");
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
        assert!(!kill.running());
    }

    /// C1: age 1.4.0's `--version` parses, and the plugin's version is read
    /// from its Homebrew keg's path (the doctor never starts the plugin).
    #[test]
    fn versions_parse_from_age_and_from_a_keg_path() {
        assert_eq!(parse_version("v1.4.0"), Some((1, 4, 0)));
        assert_eq!(parse_version("v1.3.2\n"), Some((1, 3, 2)));
        let keg = |p: &str| version_from_keg_path(Path::new(p), "age-plugin-se");
        assert_eq!(keg("/opt/homebrew/Cellar/age-plugin-se/0.3.0/bin/age-plugin-se"), Some((0, 3, 0)));
        assert_eq!(keg("/opt/homebrew/Cellar/age-plugin-se/0.3.0_1/bin/age-plugin-se"), Some((0, 3, 0)));
        assert_eq!(keg("/usr/local/Cellar/age-plugin-se/0.4.1_1/bin/age-plugin-se"), Some((0, 4, 1)));
        for not_a_keg in [
            "/opt/homebrew/bin/age-plugin-se",
            "/nonexistent/c1/age-plugin-se",
            "/opt/homebrew/Cellar/age/1.4.0/bin/age",
            "/opt/homebrew/Cellar/age/1.4.0/bin/age-plugin-se",
            "/opt/homebrew/Cellar/age-plugin-se/HEAD-c1/bin/age-plugin-se",
            "age-plugin-se",
        ] {
            assert_eq!(keg(not_a_keg), None, "{not_a_keg}");
        }
    }

    /// C1: a pre-release or Go pseudo-version compares by the numbers it
    /// starts with (a build after v1.4.0 is newer than it, so the doctor
    /// warns), plain versions read as they did, and a version without
    /// numbers stays unknown.
    #[test]
    fn versions_with_a_suffix_compare_by_their_numbers() {
        for (text, version) in [
            ("1.4.1-rc.1", (1, 4, 1)),
            ("v1.4.1-rc1", (1, 4, 1)),
            ("v1.4.1-0.20261201000000-abcdef123456", (1, 4, 1)),
            ("v1.4.1-0.20261201000000-abcdef123456+dirty", (1, 4, 1)),
            ("v1.5.0-0.20261201000000-abcdef123456", (1, 5, 0)),
            ("v1.4.0-rc.2", (1, 4, 0)),
            ("v1.4.0", (1, 4, 0)),
            ("1.3.2", (1, 3, 2)),
            ("v1.4", (1, 4, 0)),
        ] {
            assert_eq!(parse_version(text), Some(version), "{text}");
        }
        assert!(parse_version("v1.4.1-0.20261201000000-abcdef123456").is_some_and(|v| v > ai_env_age::CHECKED_RELEASES.0));
        for unknown in ["(devel)", "vHEAD-abcdef123456", "", "v.4.0"] {
            assert_eq!(parse_version(unknown), None, "{unknown}");
        }
    }

    /// C1: from age 1.4.0 on, `keygen_x25519` refuses before it starts
    /// age-keygen (these paths do not exist: starting it would fail another
    /// way), with the refusal its caller gives (keygen's or `--new-recovery`'s).
    #[test]
    fn keygen_x25519_refuses_before_running_a_post_quantum_age_keygen() {
        let missing = PathBuf::from("/nonexistent/c1/age-keygen");
        for version in [(1, 4, 0), (1, 4, 1), (2, 0, 0)] {
            let tool = AgeTool { age: missing.clone(), age_keygen: missing.clone(), version };
            assert!(tool.keygen_makes_pq(), "{version:?}");
            for refusal in [pq_new_key_refusal, pq_new_recovery_refusal] {
                let Err(e) = tool.keygen_x25519(refusal) else { panic!("age {version:?}: not refused") };
                assert_eq!(e.exit_code(), 1, "{e}");
                let text = e.to_string();
                assert!(text.contains("post-quantum identities (AGE-SECRET-KEY-PQ-1") && text.contains("nothing was created"), "{text}");
                assert_eq!(text, refusal().to_string());
            }
        }
        assert_ne!(pq_new_key_refusal().to_string(), pq_new_recovery_refusal().to_string());
        let older = AgeTool { age: missing.clone(), age_keygen: missing, version: (1, 3, 2) };
        assert!(!older.keygen_makes_pq());
        let Err(e) = older.keygen_x25519(pq_new_key_refusal) else { panic!("there is no age-keygen to run") };
        assert!(e.to_string().starts_with("cannot run age-keygen"), "age 1.3 gets as far as starting it: {e}");
    }
}
