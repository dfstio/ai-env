//! A process started detached from this one (go-live W1: `ai-env relay agent --detach`), std and libc only:
//! `remote::prewarm`'s double fork, generalized. The intermediate exits at once and is reaped here, so the process
//! is never a child of this one, and outlives it and its terminal. In the process, in this order: SIGINT, SIGTERM and
//! SIGHUP set back to their defaults and unblocked, when asked (a `SIG_IGN` inherited from make, `nohup` or a
//! non-interactive shell, or a mask a terminal passed down, would otherwise defeat a later stop); `setsid` (a session
//! of its own: no controlling terminal, and no hangup when this one's session ends); `chdir("/")`; stdin on
//! `/dev/null`, stdout and stderr on the given log file or on `/dev/null`; every other descriptor closed; and `execve`
//! of an absolute path (no shell, no `PATH`) with the environment the caller built, [`env`]'s by default. Everything is
//! built before the first fork; after it only async-signal-safe calls run. The caller waits for the two forks, never
//! for the exec (a failed exec is the process's exit 127).
//!
//! The prewarm keeps its own copy (`remote::prewarm::spawn_detached`, which also hands its lock on fd 3).
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// The stop signals [`spawn`] sets back to their defaults (and unblocks) in the detached process when asked.
const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Where the detached process's stdout and stderr go.
#[derive(Debug, Clone, Copy)]
pub enum Out<'a> {
    /// `/dev/null`.
    Null,
    /// This open file (the caller opened it for appending: the process writes its lines there).
    Log(&'a File),
}

/// The environment a detached process starts with: the prewarm's (`remote::prewarm::prewarm_env`: none of the
/// credentials ai-env knows, no name holding TOKEN, KEY, SECRET or PASSWORD), minus [`kept`]'s names: the runner's
/// marker `AI_ENV_BRIDGE_AS` and every `AWS_*` name.
#[must_use]
pub fn env() -> Vec<CString> {
    crate::bridge::remote::prewarm::prewarm_env().into_iter().filter(|pair| kept(pair.as_bytes())).collect()
}

/// Whether a `NAME=value` pair of [`env`] stays: its name is neither `AI_ENV_BRIDGE_AS` (`ai-env as`' marker, whose key
/// a detached process never holds, and must never take for its own) nor any `AWS_*` (the aws CLI's settings and keys:
/// a detached process asks AWS nothing with what the shell that started it happened to hold). Names compare in upper
/// case, as the prewarm's filter compares them.
fn kept(pair: &[u8]) -> bool {
    let name = pair.split(|b| *b == b'=').next().unwrap_or_default().to_ascii_uppercase();
    name != b"AI_ENV_BRIDGE_AS" && !name.starts_with(b"AWS_")
}

/// `name=value` in `env`, in place of any value `env` holds for `name` (an absolute path the detached process needs at
/// `/`, where it runs).
pub fn set_var(env: &mut Vec<CString>, name: &str, value: &OsStr) -> std::io::Result<()> {
    let prefix = format!("{name}=");
    env.retain(|pair| !pair.as_bytes().starts_with(prefix.as_bytes()));
    let mut pair = prefix.into_bytes();
    pair.extend_from_slice(value.as_bytes());
    env.push(CString::new(pair).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("a NUL in the detached process's {name}")))?);
    Ok(())
}

/// The descriptors open now above 2 (`/dev/fd`), but `keep`.
fn open_fds(keep: &[RawFd]) -> Vec<RawFd> {
    let Ok(dir) = std::fs::read_dir("/dev/fd") else { return Vec::new() };
    dir.flatten().filter_map(|e| e.file_name().to_str()?.parse::<RawFd>().ok()).filter(|fd| *fd > 2 && !keep.contains(fd)).collect()
}

/// `fd` duplicated at 10 or above, close-on-exec: out of the way of the process's 0 to 2, whatever this one was
/// started with.
fn dup_high(fd: RawFd) -> std::io::Result<OwnedFd> {
    // SAFETY: fcntl(2) F_DUPFD_CLOEXEC on an open descriptor; the new one is owned below.
    let new = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
    if new < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `new` is a fresh descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

/// Start `program <args…>` detached with the environment `env` (see the module doc), and its pid. `program` must be an
/// absolute path. `reset_stops`: SIGINT, SIGTERM and SIGHUP back to their defaults and unblocked in the process before
/// its exec.
pub fn spawn(program: &Path, args: &[&OsStr], env: &[CString], out: Out<'_>, reset_stops: bool) -> std::io::Result<u32> {
    let invalid = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("the detached process's {what}"));
    if !program.is_absolute() {
        return Err(invalid("program is not an absolute path"));
    }
    let cstr = |b: &[u8]| CString::new(b).map_err(|_| invalid("argv holds a NUL"));
    let path = cstr(program.as_os_str().as_bytes())?;
    let mut argv_c = vec![path.clone()];
    for a in args {
        argv_c.push(cstr(a.as_bytes())?);
    }
    let mut argv: Vec<*const libc::c_char> = argv_c.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut envp: Vec<*const libc::c_char> = env.iter().map(|e| e.as_ptr()).collect();
    envp.push(std::ptr::null());
    let root = cstr(b"/")?;
    // The defaults and the mask the stop signals get back, built here: the process only installs them.
    // SAFETY: a zeroed `struct sigaction` is valid (no flags, an empty mask), its handler set to SIG_DFL below.
    let mut default: libc::sigaction = unsafe { std::mem::zeroed() };
    default.sa_sigaction = libc::SIG_DFL;
    // SAFETY: a zeroed `sigset_t` is valid; sigemptyset(3) and sigaddset(3) only write it.
    let mut stops: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: as above, on the local set.
    unsafe {
        libc::sigemptyset(&raw mut stops);
        for sig in STOP_SIGNALS {
            libc::sigaddset(&raw mut stops, sig);
        }
    }
    let null = File::options().read(true).write(true).open("/dev/null")?;
    let null_hi = dup_high(null.as_raw_fd())?;
    let out_hi = match out {
        Out::Null => dup_high(null.as_raw_fd())?,
        Out::Log(file) => dup_high(file.as_raw_fd())?,
    };
    let (mut pid_r, pid_w) = std::io::pipe()?;
    let (null_fd, out_fd, w_fd) = (null_hi.as_raw_fd(), out_hi.as_raw_fd(), pid_w.as_raw_fd());
    let close = open_fds(&[null_fd, out_fd, w_fd, pid_r.as_raw_fd()]);
    // SAFETY: fork(2); after it the child runs only async-signal-safe calls (fork, sigaction, sigprocmask, setsid,
    // chdir, dup2, close, execve, write, _exit) on data built above.
    let middle = unsafe { libc::fork() };
    if middle < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if middle == 0 {
        // SAFETY: see above; this process only forks once more and exits.
        unsafe {
            let detached = libc::fork();
            if detached == 0 {
                if reset_stops {
                    for sig in STOP_SIGNALS {
                        libc::sigaction(sig, &raw const default, std::ptr::null_mut());
                    }
                    libc::sigprocmask(libc::SIG_UNBLOCK, &raw const stops, std::ptr::null_mut());
                }
                libc::setsid();
                libc::chdir(root.as_ptr());
                libc::dup2(null_fd, 0);
                libc::dup2(out_fd, 1);
                libc::dup2(out_fd, 2);
                for fd in &close {
                    libc::close(*fd);
                }
                libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
            if detached > 0 {
                let bytes = u32::try_from(detached).unwrap_or(0).to_ne_bytes();
                libc::write(w_fd, bytes.as_ptr().cast(), bytes.len());
            }
            libc::_exit(if detached > 0 { 0 } else { 1 });
        }
    }
    drop(pid_w);
    let mut bytes = [0_u8; 4];
    let read = pid_r.read_exact(&mut bytes);
    loop {
        let mut status = 0;
        // SAFETY: waitpid(2) on the intermediate child this process forked.
        if unsafe { libc::waitpid(middle, &raw mut status, 0) } >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
    read.map_err(|_| std::io::Error::other("the detached process's fork failed"))?;
    Ok(u32::from_ne_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(env: &[CString]) -> Vec<String> {
        env.iter().map(|e| e.to_string_lossy().split('=').next().unwrap_or_default().to_string()).collect()
    }

    /// The detached process's environment holds no `AWS_*` name and no `AI_ENV_BRIDGE_AS`, in any case, while every
    /// other name the prewarm's filter keeps stays (`PATH`, `HOME`, the bridge's own `AI_ENV_*`, a lab knob).
    #[test]
    fn the_detached_environment_holds_no_aws_name_and_no_runner_marker() {
        for dropped in ["AWS_PROFILE=dev", "AWS_CONFIG_FILE=/dev/null", "AWS_REGION=eu-central-1", "AI_ENV_BRIDGE_AS=ops:9002", "aws_profile=dev", "Ai_Env_Bridge_As=ops:9002", "AWS_=x"] {
            assert!(!kept(dropped.as_bytes()), "{dropped}");
        }
        for stays in ["PATH=/usr/bin:/bin", "HOME=/Users/someone", "AI_ENV_BRIDGE_DIR=/tmp/b", "AI_ENV_DIR=/tmp/k", "AI_ENV_BRIDGE_LAB_BACKOFF_MS=1", "AWSX=1", "MY_AWS_NOTE=1", "AI_ENV_BRIDGE_ASK=1", "EMPTY="] {
            assert!(kept(stays.as_bytes()), "{stays}");
        }
        // And what this test process would hand on: nothing the prewarm drops, nothing of the two above.
        for name in names(&env()) {
            let upper = name.to_ascii_uppercase();
            assert!(upper != "AI_ENV_BRIDGE_AS" && !upper.starts_with("AWS_"), "{name}");
            assert!(!crate::age_cmd::CHILD_ENV_REMOVED.contains(&upper.as_str()), "{name}");
            assert!(!["TOKEN", "KEY", "SECRET", "PASSWORD"].iter().any(|w| upper.contains(w)), "{name}");
        }
    }

    /// `set_var` replaces a name's value (never a second pair) and refuses a NUL.
    #[test]
    fn set_var_replaces_a_value() {
        let mut env = vec![CString::new("AI_ENV_BRIDGE_DIR=relative").unwrap(), CString::new("AI_ENV_BRIDGE_DIRX=other").unwrap(), CString::new("PATH=/bin").unwrap()];
        set_var(&mut env, "AI_ENV_BRIDGE_DIR", OsStr::new("/abs/bridge")).unwrap();
        let text: Vec<String> = env.iter().map(|e| e.to_string_lossy().into_owned()).collect();
        assert_eq!(text, ["AI_ENV_BRIDGE_DIRX=other", "PATH=/bin", "AI_ENV_BRIDGE_DIR=/abs/bridge"]);
        assert!(set_var(&mut env, "X", OsStr::from_bytes(b"a\0b")).is_err());
    }

    /// A program given by a relative path is refused before any fork.
    #[test]
    fn only_an_absolute_program_is_spawned() {
        let e = spawn(Path::new("ai-env"), &[], &[], Out::Null, true).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
    }
}
