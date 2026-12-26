//! A pseudo-terminal, for what a person does at a real one: the paste-back of
//! `ai-env keygen` (tests/cli.rs, tests/hardware.rs) and the `ai-env edit` form
//! (tests/cli.rs). The child leads a session whose controlling terminal, stdin,
//! stdout and stderr it is, in the kernel's own modes: what a test types passes
//! through a terminal's line editing and its limits.
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long a step may take on a loaded machine (alone it takes milliseconds).
const PATIENCE: Duration = Duration::from_secs(120);

pub struct Pty {
    child: Child,
    master: File,
    shown: Arc<Mutex<Vec<u8>>>,
    reader: std::thread::JoinHandle<()>,
}

impl Pty {
    /// Starts `cmd` on a terminal of 100 columns and 30 rows.
    pub fn start(mut cmd: Command) -> Self {
        let (mut master, mut slave) = (-1, -1);
        let mut size = libc::winsize { ws_row: 30, ws_col: 100, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: three valid pointers to locals; the name and the modes may be null.
        let rc = unsafe {
            libc::openpty(&raw mut master, &raw mut slave, std::ptr::null_mut(), std::ptr::null_mut(), &raw mut size)
        };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
        for fd in [master, slave] {
            // SAFETY: fd is one of the two descriptors openpty just returned.
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) }, 0, "FD_CLOEXEC");
        }
        // SAFETY: openpty returned two open descriptors that nothing else owns.
        let (master, slave) = unsafe { (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        cmd.stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // SAFETY: runs in the forked child before exec, where stdin is the
        // terminal already; setsid and ioctl are async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 || libc::ioctl(0, libc::c_ulong::from(libc::TIOCSCTTY), 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().expect("the child on its terminal");
        drop(cmd); // this process's copies of the child's end
        let shown = Arc::new(Mutex::new(Vec::new()));
        let (mut from, to) = (master.try_clone().unwrap(), Arc::clone(&shown));
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // Ends with EOF or EIO once the child's end is closed.
            while let Ok(n @ 1..) = from.read(&mut buf) {
                to.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(&buf[..n]);
            }
        });
        Self { child, master, shown, reader }
    }

    /// Everything the terminal has shown so far.
    pub fn shown(&self) -> String {
        String::from_utf8_lossy(&self.shown.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }

    /// [`Self::shown`] for a failure's message: without the identity a ceremony
    /// shows, a throwaway one or not.
    fn told(&self) -> String {
        self.shown().lines().filter(|l| !l.contains("AGE-SECRET-KEY-")).collect::<Vec<_>>().join("\n")
    }

    /// Waits until `done`, and fails, naming `what`, when the child ends or
    /// [`PATIENCE`] runs out first.
    pub fn wait_for(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        while !done(self) {
            let ended = self.child.try_wait().unwrap();
            if ended.is_none() && start.elapsed() < PATIENCE {
                std::thread::sleep(Duration::from_millis(20));
            } else if !done(self) {
                panic!("no {what} (the child: {ended:?}): {}", self.told());
            }
        }
    }

    /// Is what is typed now shown? A paste must wait until it is not.
    pub fn echoes(&self) -> bool {
        // SAFETY: an all-zero termios is a valid value of the plain C struct.
        let mut modes: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: the terminal this owns, and a valid pointer to a local.
        let rc = unsafe { libc::tcgetattr(self.master.as_raw_fd(), &raw mut modes) };
        assert_eq!(rc, 0, "tcgetattr: {}", std::io::Error::last_os_error());
        modes.c_lflag & libc::ECHO != 0
    }

    /// Types `text`: Enter is `\r`.
    pub fn type_text(&mut self, text: &str) {
        self.master.write_all(text.as_bytes()).unwrap();
    }

    /// Pastes `line` at `prompt`, once the terminal no longer shows what is typed.
    pub fn paste(&mut self, prompt: &str, line: &str) {
        self.wait_for(prompt, |t| t.shown().contains(prompt) && !t.echoes());
        self.type_text(&format!("{line}\r"));
    }

    /// The recovery ceremony as a person has it: the identity shown, a line of
    /// its own in an 80-column terminal, is pasted back, first without its last
    /// character, then whole. Returns it, and all the terminal showed.
    pub fn ceremony(&mut self) -> (String, String) {
        let identity = self.paste_back();
        let (status, shown) = self.finish();
        assert!(status.success(), "{status}: {}", shown.replace(&identity, "IDENTITY"));
        assert!(shown.contains("that is not a valid AGE-SECRET-KEY line"), "the cut paste was refused");
        assert_eq!(shown.matches(&identity).count(), 1, "shown once: the pastes are not");
        (identity, shown)
    }

    /// [`Self::ceremony`] up to the last paste: what the command does then may
    /// also fail.
    pub fn paste_back(&mut self) -> String {
        let first = "Paste the recovery identity back to confirm you saved it (attempt 1/3): ";
        self.wait_for(first, |t| t.shown().contains(first));
        let shown = self.shown();
        let identity = shown.lines().find(|l| l.starts_with("AGE-SECRET-KEY-PQ-1")).expect("an identity").trim_end().to_string();
        assert_eq!(identity.len(), 77, "the real length of a post-quantum identity");
        self.paste(first, &identity[..identity.len() - 1]);
        self.paste("(attempt 2/3): ", &identity);
        identity
    }

    /// The child's status, and all the terminal showed.
    pub fn finish(&mut self) -> (ExitStatus, String) {
        let start = Instant::now();
        let status = loop {
            match self.child.try_wait().unwrap() {
                Some(status) => break status,
                None if start.elapsed() > PATIENCE => panic!("the child did not end: {}", self.told()),
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        while !self.reader.is_finished() && start.elapsed() < PATIENCE {
            std::thread::sleep(Duration::from_millis(5));
        }
        (status, self.shown())
    }
}

impl Drop for Pty {
    /// No child outlives a test that failed.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
