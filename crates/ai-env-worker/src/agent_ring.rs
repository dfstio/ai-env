//! A worker's ring file: the public halves of the owner's agent keys, on the worker's own host. Whoever can write it can
//! mint tokens this worker takes, so it is root's and nobody else's to write; the relay never sees or sends it.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::agent_jwt::RingKey;
use crate::agent_lists::{parse_agent_ring, render_agent_ring, ring_keys, AgentKeyEntry, AGENT_RING_FILE_MAX};

/// The keys a worker verifies agent tokens with: 1 to 4. Read once, at the start: a new file counts from the next one.
#[derive(Clone)]
pub struct AgentRing {
    keys: Vec<RingKey>,
}

/// How many keys, never one of them.
impl fmt::Debug for AgentRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgentRing({} keys)", self.keys.len())
    }
}

impl AgentRing {
    /// The file that `ai-env relay token-key show --ring` printed, installed as root's with mode 0644. A key past its
    /// `not_after` is no fault here: its tokens are refused, call by call.
    pub fn read(path: &Path) -> Result<AgentRing, AgentRingError> {
        read_owned_by(path, 0)
    }

    /// A ring of these entries, with the file's own refusals: for tests, which can make no file of root's.
    #[doc(hidden)]
    pub fn of(entries: &[AgentKeyEntry]) -> Result<AgentRing, AgentRingError> {
        render_agent_ring(entries).map_err(|e| AgentRingError(e.to_string()))?;
        keys_of(entries).map_err(AgentRingError)
    }

    pub(crate) fn keys(&self) -> &[RingKey] {
        &self.keys
    }
}

fn keys_of(entries: &[AgentKeyEntry]) -> Result<AgentRing, String> {
    ring_keys(entries).map(|keys| AgentRing { keys }).map_err(|e| e.to_string())
}

/// The ring of a regular file of `uid` that nobody else can write, read through no symlink and only up to its cap.
fn read_owned_by(path: &Path, uid: u32) -> Result<AgentRing, AgentRingError> {
    let shown = path.display();
    let refused = |why: String| AgentRingError(format!("{shown}: {why}"));
    let unread = |e: std::io::Error| AgentRingError(format!("cannot read {shown}: {e}"));
    let meta = std::fs::symlink_metadata(path).map_err(unread)?;
    if meta.file_type().is_symlink() {
        return Err(refused("is a symlink: point agent_ring at the file itself".to_string()));
    }
    if !meta.file_type().is_file() {
        return Err(refused("is not a regular file".to_string()));
    }
    if meta.uid() != uid {
        return Err(refused(format!("is owned by uid {}, not {}", meta.uid(), if uid == 0 { "root".to_string() } else { uid.to_string() })));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(refused(format!("is writable by its group or others (mode {mode:04o}): chmod go-w")));
    }
    let cap = AGENT_RING_FILE_MAX as u64;
    if meta.len() > cap {
        return Err(refused(format!("is {} bytes, over {cap}", meta.len())));
    }
    // O_NOFOLLOW and O_NONBLOCK: a symlink or a FIFO swapped in since the lstat fails or never blocks.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| AgentRingError(format!("cannot open {shown}: {e}")))?;
    let opened = file.metadata().map_err(unread)?;
    if !opened.file_type().is_file() || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(refused("changed while it was opened".to_string()));
    }
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes).map_err(unread)?;
    if bytes.len() as u64 > cap {
        return Err(refused(format!("is over {cap} bytes")));
    }
    let text = String::from_utf8(bytes).map_err(|_| refused("is not UTF-8 text".to_string()))?;
    let entries = parse_agent_ring(&text).map_err(|e| refused(e.to_string()))?;
    keys_of(&entries).map_err(refused)
}

/// A ring file refused, naming the path and never a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct AgentRingError(String);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_lists::{key_entry, ACTIVE, STANDBY};
    use crate::test_keys::test_mldsa_key;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    const UNTIL: &str = "2027-10-29T23:59:59Z";

    fn entry(n: u8, standing: &str) -> AgentKeyEntry {
        key_entry("mac", test_mldsa_key(n).public_key(), UNTIL, standing)
    }

    fn euid() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn kids(ring: &AgentRing) -> Vec<&str> {
        ring.keys().iter().map(|k| k.kid.as_str()).collect()
    }

    /// J-T400: the file as `token-key show --ring` prints it, of one key and of four, read back.
    #[test]
    fn a_ring_file_gives_its_keys() {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("agent-ring.json");
        let four = [entry(1, ACTIVE), entry(2, STANDBY), entry(3, ACTIVE), entry(4, STANDBY)];
        for entries in [&four[..1], &four[..]] {
            let text = render_agent_ring(entries).expect("renders");
            for text in [text.clone(), format!("{text}\n")] {
                fs::write(&path, text).expect("written");
                fs::set_permissions(&path, Permissions::from_mode(0o644)).expect("0644");
                let ring = read_owned_by(&path, euid()).expect("a ring");
                let mut want: Vec<&str> = entries.iter().map(|e| e.kid.as_str()).collect();
                let mut have = kids(&ring);
                want.sort_unstable();
                have.sort_unstable();
                assert_eq!(have, want);
                assert!(ring.keys().iter().all(|k| k.allow.is_none() && k.restricted.is_empty() && k.not_after == 1_824_854_399));
                assert_eq!(format!("{ring:?}"), format!("AgentRing({} keys)", entries.len()));
            }
        }
        assert_eq!(kids(&AgentRing::of(&four).expect("a ring")).len(), 4);
        let past = AgentKeyEntry { not_after: "2020-01-01T00:00:00Z".into(), ..entry(1, ACTIVE) };
        assert!(AgentRing::of(&[past]).is_ok(), "a key past its end starts a worker");
    }

    /// J-T400: every file that is not root's alone, or holds no ring, is refused, with its own text.
    #[test]
    fn a_ring_file_that_others_could_have_written_is_refused() {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("agent-ring.json");
        let shown = path.display().to_string();
        let no = |path: &Path, uid: u32| read_owned_by(path, uid).expect_err("refused").to_string();
        let put = |bytes: &[u8], mode: u32| {
            fs::write(&path, bytes).expect("written");
            fs::set_permissions(&path, Permissions::from_mode(mode)).expect("its mode");
        };
        assert!(no(&path, euid()).starts_with(&format!("cannot read {shown}: No such file")));
        let good = render_agent_ring(&[entry(1, ACTIVE)]).expect("renders");
        put(good.as_bytes(), 0o644);
        let other = euid() + 1;
        assert_eq!(no(&path, other), format!("{shown}: is owned by uid {}, not {other}", euid()));
        if euid() != 0 {
            let e = AgentRing::read(&path).expect_err("not root's").to_string();
            assert_eq!(e, format!("{shown}: is owned by uid {}, not root", euid()));
        }
        for mode in [0o664, 0o646, 0o666] {
            put(good.as_bytes(), mode);
            assert_eq!(no(&path, euid()), format!("{shown}: is writable by its group or others (mode {mode:04o}): chmod go-w"));
        }
        put(&vec![b' '; AGENT_RING_FILE_MAX + 1], 0o600);
        assert_eq!(no(&path, euid()), format!("{shown}: is 16385 bytes, over 16384"));
        put(b"\xff\xfe", 0o600);
        assert_eq!(no(&path, euid()), format!("{shown}: is not UTF-8 text"));
        // The list's own refusals: an empty file and an empty ring among them.
        for bad in ["", "{}", "planted"] {
            put(bad.as_bytes(), 0o600);
            assert!(no(&path, euid()).starts_with(&format!("{shown}: agent-ring: ")), "{bad:?}");
        }
        put(b"[]", 0o600);
        assert_eq!(no(&path, euid()), format!("{shown}: agent-ring: 0 entries, not 1 to 4"));
        let ruled = AgentKeyEntry { allow: Some(vec!["a/b".into()]), ..entry(1, ACTIVE) };
        put(serde_json::to_string(std::slice::from_ref(&ruled)).expect("json").as_bytes(), 0o600);
        assert_eq!(no(&path, euid()), format!("{shown}: agent-ring: entry 0: rules have no place in a worker's ring"));
        put(good.as_bytes(), 0o000);
        if euid() != 0 {
            assert!(no(&path, euid()).starts_with(&format!("cannot open {shown}: Permission denied")));
        }
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).expect("a symlink");
        assert_eq!(no(&link, euid()), format!("{}: is a symlink: point agent_ring at the file itself", link.display()));
        assert_eq!(no(dir.path(), euid()), format!("{}: is not a regular file", dir.path().display()));
        let fifo = dir.path().join("fifo");
        assert!(std::process::Command::new("/usr/bin/mkfifo").arg(&fifo).status().expect("mkfifo runs").success());
        assert_eq!(no(&fifo, euid()), format!("{}: is not a regular file", fifo.display()), "and never waited for");

        assert_eq!(AgentRing::of(&[]).expect_err("empty").to_string(), "agent-ring: 0 entries, not 1 to 4");
        assert_eq!(AgentRing::of(&[ruled]).expect_err("rules").to_string(), "agent-ring: entry 0: rules have no place in a worker's ring");
    }
}
