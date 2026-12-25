//! microvm61b: the check `ai-env worker edit` runs before each save of the form, the bridge's alone. `edit/mod.rs`
//! declares this module only with the bridge feature, and a no-op `before_save` in its place without it, so the
//! classic editor of the VM's build compiles as it did before the check existed (its image's binary unchanged).
//!
//! [`with_check`] runs an edit session (`edit::run_edit`) with a [`SaveCheck`]: each save of that session first walks
//! the form's entries through the check ([`Entries`]), one value opened into the scratch at a time and wiped after it.
//! A refusal is the save's error, so the form stays open with `SAVE FAILED: refused: <reason> (nothing written)` in
//! its status line, and nothing is written. A session without one (the classic `ai-env edit`) runs no check.
use super::{Prekey, Row, Scratch};
use crate::errors::{CliError, Result};
use std::cell::Cell;

/// What [`Entries::each`] calls with each entry: its name and raw value; an `Err` ends the walk.
pub type Visit<'a> = dyn FnMut(&str, &[u8]) -> std::result::Result<(), String> + 'a;

/// What a [`SaveCheck`] reads: the document's entries, one value in the clear at a time.
pub trait Entries {
    /// Call `f` with each entry's name and raw value (the text after `=`, quotes included), in the file's order, the
    /// value in the scratch and wiped after each call; the first `Err` ends the walk and is returned.
    fn each(&mut self, f: &mut Visit<'_>) -> std::result::Result<(), String>;
}

/// A check run before each save: `Err` refuses it with that reason in the status line, and nothing is written (the
/// form stays open to fix it). It must never put a value in its reason.
pub type SaveCheck = fn(&mut dyn Entries) -> std::result::Result<(), String>;

thread_local! {
    /// The check of the session [`with_check`] runs on this thread: none outside one.
    static CHECK: Cell<Option<SaveCheck>> = const { Cell::new(None) };
}

/// `session` (an `edit::run_edit` on this thread) with `check` run before each of its saves; the check before it is
/// back once `session` returns or unwinds.
pub fn with_check<R>(check: SaveCheck, session: impl FnOnce() -> R) -> R {
    /// The check found when the session began, put back when it ends.
    struct Restore(Option<SaveCheck>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CHECK.set(self.0);
        }
    }
    let _restore = Restore(CHECK.replace(Some(check)));
    session()
}

/// A save's first step (`edit::save`): the session's check over `rows`' entries, when [`with_check`] gave one. Its
/// refusal is the save's error, `refused: <reason> (nothing written)`, and the scratch is wiped either way.
pub(super) fn before_save(rows: &[Row], scratch: &mut Scratch, prekey: &Prekey) -> Result<()> {
    let Some(check) = CHECK.get() else {
        return Ok(());
    };
    let verdict = check(&mut Walk { rows, scratch: &mut *scratch, prekey });
    scratch.wipe();
    verdict.map_err(|why| CliError::Msg(format!("refused: {why} (nothing written)")))
}

/// The entries of `rows`, each value opened from its cell into `scratch` for one call.
struct Walk<'a> {
    rows: &'a [Row],
    scratch: &'a mut Scratch,
    prekey: &'a Prekey,
}

impl Entries for Walk<'_> {
    fn each(&mut self, f: &mut Visit<'_>) -> std::result::Result<(), String> {
        let prekey = self.prekey;
        for row in self.rows {
            if let Row::Entry(entry) = row {
                self.scratch.load_with(|buf| entry.cell.open(prekey, &entry.name, buf)).map_err(|e| e.to_string())?;
                let r = f(&entry.name, self.scratch.as_bytes());
                self.scratch.wipe();
                r?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{save, Document, EditOpts, FormState};
    use super::*;
    use crate::age_cmd::AgeTool;
    use crate::dotenv::parse_lines;
    use crate::store::Keystore;
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    thread_local! {
        /// What the tests' checks saw, `NAME=raw` per entry, on this test's thread.
        static SEEN: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// A check that records every entry and passes.
    fn seeing(entries: &mut dyn Entries) -> std::result::Result<(), String> {
        entries.each(&mut |name, raw| {
            SEEN.with_borrow_mut(|s| s.push(format!("{name}={}", String::from_utf8_lossy(raw))));
            Ok(())
        })
    }

    /// A check that records the entries up to `B` and refuses it.
    fn refusing_b(entries: &mut dyn Entries) -> std::result::Result<(), String> {
        entries.each(&mut |name, raw| {
            SEEN.with_borrow_mut(|s| s.push(format!("{name}={}", String::from_utf8_lossy(raw))));
            if name == "B" {
                Err("B is refused".to_string())
            } else {
                Ok(())
            }
        })
    }

    /// The repo's fake age (`tests/fakes/age.sh`) at explicit paths, each call logged to `log`: no PATH, no probe.
    fn fake_age(dir: &Path, log: &Path) -> AgeTool {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fakes/age.sh");
        assert!(!log.display().to_string().contains('\''), "a log path with a quote would not survive the wrapper");
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        // Through `sh`: the repo keeps the fake non-executable.
        let script = format!("#!/bin/sh\nFAKE_AGE_LOG='{}'\nexport FAKE_AGE_LOG\nexec /bin/sh {} \"$@\"\n", log.display(), src.display());
        let (age, keygen) = (bin.join("age"), bin.join("age-keygen"));
        for p in [&age, &keygen] {
            std::fs::write(p, &script).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        AgeTool::for_tests(age, keygen, (1, 3, 2))
    }

    /// A save check sees every entry's name and raw value, one at a time, in the file's order, and the scratch is
    /// wiped after each; its `Err` ends the walk.
    #[test]
    fn a_save_check_walks_the_entries_one_value_at_a_time() {
        let prekey = Prekey::new().unwrap();
        let doc = Document::seal_from(parse_lines("# c\nA=1\n\nexport B='two'\nC=\"3\"\n").unwrap(), &prekey).unwrap();
        let mut scratch = Scratch::new().unwrap();
        let mut seen = Vec::new();
        let mut walk = Walk { rows: &doc.rows, scratch: &mut scratch, prekey: &prekey };
        walk.each(&mut |name, raw| {
            seen.push(format!("{name}={}", String::from_utf8_lossy(raw)));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, ["A=1", "B='two'", "C=\"3\""]);
        let mut calls = 0;
        let stop = walk.each(&mut |name, _| {
            calls += 1;
            if name == "B" { Err("B is refused".to_string()) } else { Ok(()) }
        });
        assert_eq!((stop, calls), (Err("B is refused".to_string()), 2), "the walk ends at the first Err");
        assert_eq!(scratch.len(), 0, "wiped after each value");
    }

    /// Each save of a session [`with_check`] runs walks the form's entries through its check first: a refusal is the
    /// save's error (`refused: <reason> (nothing written)`), before age is ever started, with no file written and the
    /// scratch wiped; a pass lets the save write the whole text. A save outside such a session (the classic
    /// `ai-env edit`), or after one ended, runs no check.
    #[test]
    fn each_save_of_a_session_with_a_check_is_checked_first_and_a_refusal_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("age.log");
        let age = fake_age(d.path(), &log);
        let store = Keystore::resolve(Some(d.path().join("keystore"))).unwrap();
        std::fs::create_dir_all(store.key_dir("k")).unwrap();
        std::fs::write(store.recipients_path("k"), format!("{}\n", crate::age_material::x25519_recipient())).unwrap();
        let identity = d.path().join("identity.txt");
        std::fs::write(&identity, format!("{}\n", crate::age_material::stand_in_identity("AGE-PLUGIN-SE-1"))).unwrap();
        let prekey = Prekey::new().unwrap();
        let doc = Document::seal_from(parse_lines("A=1\nB=two\n").unwrap(), &prekey).unwrap();
        let mut state = FormState::new(doc, "w.env".into(), false);
        let mut scratch = Scratch::new().unwrap();
        let opts = EditOpts { file: d.path().join("w.env"), key: None, identity: None, insecure_terminal: false };
        let calls = || std::fs::read_to_string(&log).unwrap_or_default();

        let refused = with_check(refusing_b, || save(&mut state, &mut scratch, &prekey, &store, &age, &opts, "k")).unwrap_err();
        assert_eq!(refused.to_string(), "refused: B is refused (nothing written)");
        assert_eq!(SEEN.take(), ["A=1", "B=two"]);
        assert!(!opts.file.exists() && calls().is_empty() && scratch.len() == 0, "the save stopped before age: {}", calls());

        with_check(seeing, || save(&mut state, &mut scratch, &prekey, &store, &age, &opts, "k")).unwrap();
        assert_eq!(SEEN.take(), ["A=1", "B=two"], "checked before the save");
        let encrypt = format!(" -e -R {}\n", store.recipients_path("k").display());
        assert!(calls().ends_with(&encrypt) && calls().lines().count() == 1, "one encryption, to the key's recipients: {}", calls());
        let cont = crate::container::read(&std::fs::read_to_string(&opts.file).unwrap()).unwrap();
        assert_eq!(&age.decrypt_to_bytes(&identity, &cont.data).unwrap()[..], b"A=1\nB=two\n");

        std::fs::remove_file(&opts.file).unwrap();
        save(&mut state, &mut scratch, &prekey, &store, &age, &opts, "k").unwrap();
        assert!(SEEN.take().is_empty() && opts.file.exists(), "no check outside a session with one");
        // Nested sessions: the inner check while it runs, the outer one back after it.
        with_check(seeing, || {
            with_check(refusing_b, || assert!(save(&mut state, &mut scratch, &prekey, &store, &age, &opts, "k").is_err()));
            SEEN.with_borrow_mut(Vec::clear);
            save(&mut state, &mut scratch, &prekey, &store, &age, &opts, "k").unwrap();
        });
        assert_eq!(SEEN.take(), ["A=1", "B=two"]);
    }
}
