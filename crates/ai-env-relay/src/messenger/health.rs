//! Whether the messenger may run. A stored message that makes the process crash must not take the data sources down
//! again and again: after the second unplanned end within ten minutes the messenger stays off until its owner switches
//! it on anew. The count lies in a folder in memory that outlives this process, and not the server.

//!
//! Its files: `running`, there while a process runs with the messenger; `ends`, when the last unplanned end was noted;
//! `held`, since when the messenger is held back.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Two unplanned ends within this many seconds hold the messenger back.
pub const WINDOW_S: u64 = 600;
const RUNNING: &str = "running";
const ENDS: &str = "ends";
const HELD: &str = "held";

/// The state folder.
#[derive(Debug, Clone)]
pub struct Health {
    dir: PathBuf,
    /// Held back since then; 0: it may run. Here too, because a broken folder keeps nothing.
    held: Arc<AtomicU64>,
}

/// What a start found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// The messenger may run.
    Run,
    /// It stays off, since this time (unix seconds), until the switch was set later than that.
    Held(u64),
}

impl Health {
    /// The folder of the settings. It is there already: the unit makes it.
    pub fn new(dir: &Path) -> Health {
        Health { dir: dir.to_path_buf(), held: Arc::default() }
    }

    /// A start of the process, before anything of the messenger runs: a `running` that was left behind is an unplanned
    /// end. A folder that cannot be read or written holds the messenger back.
    pub fn start(&self, now: u64) -> Start {
        let held = self.look(now).unwrap_or_else(|e| {
            tracing::error!("messenger: its state folder: {e}");
            Some(now)
        });
        self.held.store(held.unwrap_or(0), Ordering::SeqCst);
        held.map_or(Start::Run, Start::Held)
    }

    /// Since when it is held back, if it is. Every step that fails is an error, and an error holds it back too.
    fn look(&self, now: u64) -> io::Result<Option<u64>> {
        if let Some(held) = self.read(HELD)? {
            return Ok(Some(held));
        }
        if !self.dir.join(RUNNING).try_exists()? {
            // Nothing to note. Whether something could be noted must be known now, not after the first crash.
            fs::write(self.dir.join("probe"), "")?;
            fs::remove_file(self.dir.join("probe"))?;
            return Ok(None);
        }
        let again = self.read(ENDS)?.is_some_and(|before| now.saturating_sub(before) <= WINDOW_S);
        self.write(ENDS, now)?;
        if again {
            self.write(HELD, now)?;
        }
        // Last: a crash before this counts the end once more, never not at all.
        fs::remove_file(self.dir.join(RUNNING))?;
        Ok(again.then_some(now))
    }

    fn read(&self, name: &str) -> io::Result<Option<u64>> {
        match fs::read_to_string(self.dir.join(name)) {
            Ok(text) => text.trim().parse().map(Some).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("`{name}` holds no time"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whole or not at all.
    fn write(&self, name: &str, at: u64) -> io::Result<()> {
        let new = self.dir.join(format!("{name}.new"));
        fs::write(&new, format!("{at}\n"))?;
        fs::rename(&new, self.dir.join(name))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.dir.join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// The owner's switch says "on", set at `at`. Whether that is later than the hold, which is then over. True without a
    /// hold. Ask after [`Health::start`], which knows of the hold.
    pub fn switched_on(&self, at: u64) -> bool {
        let held = self.held.load(Ordering::SeqCst);
        if held == 0 {
            return true;
        }
        if at <= held {
            return false;
        }
        // The count begins anew. What cannot be removed would hold it back again at the next start: then it is not over.
        if let Err(e) = self.remove(ENDS).and_then(|()| self.remove(HELD)) {
            tracing::error!("messenger: its state folder: {e}");
            return false;
        }
        self.held.store(0, Ordering::SeqCst);
        true
    }

    /// The messenger begins to serve. It must not if this fails.
    pub fn running(&self) -> io::Result<()> {
        fs::write(self.dir.join(RUNNING), "")
    }

    /// An orderly end.
    pub fn ended(&self) {
        if let Err(e) = self.remove(RUNNING) {
            tracing::error!("messenger: its state folder: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    /// A process that starts at `now`; it runs with the messenger if it may.
    fn process(dir: &Path, now: u64) -> (Health, Start) {
        let health = Health::new(dir);
        let start = health.start(now);
        if start == Start::Run {
            health.running().expect("a folder");
        }
        (health, start)
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir).expect("a folder").map(|f| f.expect("a file").file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn two_unplanned_ends_within_ten_minutes_hold_it_until_a_later_switch() {
        let dir = tempfile::tempdir().expect("a folder");
        let dir = dir.path();
        assert_eq!(process(dir, NOW).1, Start::Run);
        assert_eq!(files(dir), ["running"]);
        assert_eq!(process(dir, NOW + 100).1, Start::Run, "the first");
        let (health, start) = process(dir, NOW + 700);
        assert_eq!(start, Start::Held(NOW + 700), "the second, 600 s after the first");
        assert_eq!(files(dir), ["ends", "held"], "it does not run");
        assert!(!health.switched_on(NOW + 699) && !health.switched_on(NOW + 700), "the switch was on before that");
        // A restart, whenever it is, changes nothing.
        let (health, start) = process(dir, NOW + 90_000);
        assert_eq!(start, Start::Held(NOW + 700));
        assert!(!health.switched_on(NOW + 700));
        assert!(health.clone().switched_on(NOW + 701));
        assert!(health.switched_on(NOW + 1), "it is over");
        assert!(files(dir).is_empty());
        // The count begins anew.
        health.running().expect("a folder");
        assert_eq!(process(dir, NOW + 90_100).1, Start::Run);
        assert_eq!(process(dir, NOW + 90_200).1, Start::Held(NOW + 90_200));
    }

    #[test]
    fn ends_that_lie_apart_and_orderly_ones_hold_nothing() {
        let dir = tempfile::tempdir().expect("a folder");
        for n in 0..5 {
            assert_eq!(process(dir.path(), NOW + n * 601).1, Start::Run);
        }
        let dir = tempfile::tempdir().expect("a folder");
        for n in 0..5 {
            let (health, start) = process(dir.path(), NOW + n);
            assert_eq!(start, Start::Run);
            assert!(health.switched_on(1), "no hold, any switch will do");
            health.ended();
            assert!(files(dir.path()).is_empty());
        }
        // A crash while the messenger did not run is not its own.
        for n in 0..5 {
            assert_eq!(Health::new(dir.path()).start(NOW + n), Start::Run);
        }
    }

    /// A clock that went back does not hide an end.
    #[test]
    fn an_end_in_the_future_counts() {
        let dir = tempfile::tempdir().expect("a folder");
        process(dir.path(), NOW);
        process(dir.path(), NOW + 5_000);
        assert_eq!(process(dir.path(), NOW).1, Start::Held(NOW));
    }

    #[test]
    fn a_broken_folder_holds_it_back() {
        use std::os::unix::fs::PermissionsExt as _;
        let outer = tempfile::tempdir().expect("a folder");
        let gone = outer.path().join("gone");
        let health = Health::new(&gone);
        assert_eq!(health.start(NOW), Start::Held(NOW));
        assert!(health.running().is_err());
        assert!(!health.switched_on(NOW), "the hold is known without a file");

        let locked = outer.path().join("locked");
        fs::create_dir(&locked).expect("a folder");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).expect("a mode");
        assert_eq!(Health::new(&locked).start(NOW), Start::Held(NOW), "nothing can be noted there");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("a mode");

        for name in [HELD, ENDS] {
            let dir = tempfile::tempdir().expect("a folder");
            fs::write(dir.path().join(name), "yesterday").expect("a file");
            fs::write(dir.path().join(RUNNING), "").expect("a file");
            let health = Health::new(dir.path());
            assert_eq!(health.start(NOW), Start::Held(NOW), "{name}");
            assert!(health.switched_on(NOW + 1));
            assert!(!dir.path().join(name).exists(), "{name}");
        }
    }
}
