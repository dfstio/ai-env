//! Executables put into a test's folder: the fakes of `tests/fakes`, scripts
//! a test holds as text, and the programs cargo built.
//!
//! macOS assesses the first exec of every new file (≈200 ms each, serialised
//! system-wide: 30 fresh copies exec'd at once took 6 s), so a copy per test
//! would start a parallel run's children seconds late. A hard link shares the
//! inode, and with it the assessment. But no two tests may share one at the
//! same time: macOS sometimes looks at another link of the inode it starts,
//! and when a test has just deleted the folder of that link, it ends the
//! starting program with SIGKILL (in the system log `syspolicyd` says "Unable
//! (errno: 2) to read file" and "Terminating process due to Malware
//! rejection"). So `CARGO_TARGET_TMPDIR/programs` keeps a few copies of each
//! program, and a test gets a hard link of one that no other folder holds: a
//! copy's link count is 1 again once the test's folder is deleted. A link is
//! never written over in place: that would change the copy for every later
//! test. Other systems have no such check: there every test links one file.
//!
//! Self-contained (std, `sha2` and `hex`): a test program without
//! `tests/common/mod.rs` includes it by `#[path]`.
#![allow(dead_code)]

use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Install `src`, a script of `tests/fakes`, at `dest` (0755).
pub fn install_fake(src: &str, dest: &Path) {
    let script = std::fs::read(src).unwrap_or_else(|e| panic!("read {src}: {e}"));
    let name = Path::new(src).file_name().and_then(|n| n.to_str()).expect("a fake's name");
    install_script(&script, name, dest);
}

/// Install `script` at `dest` (0755); no other script or program installed
/// here has its `name`.
pub fn install_script(script: &[u8], name: &str, dest: &Path) {
    use sha2::Digest as _;
    let digest = hex::encode(sha2::Sha256::digest(script));
    install(name, &digest[..16], dest, |copy| std::fs::write(copy, script).unwrap_or_else(|e| panic!("write {}: {e}", copy.display())));
}

/// Install the program cargo built at `built` (`CARGO_BIN_EXE_…`) at `dest`.
/// Its length and mtime name the build: a digest of its 90 MB or more takes
/// seconds in a debug build, and its inode is a new one at every `cargo test`
/// (cargo copies the program into place again, its mtime kept).
pub fn install_built(built: &Path, dest: &Path) {
    if !cfg!(target_os = "macos") {
        return link(built, dest);
    }
    let build = |program: &Path| {
        let meta = std::fs::metadata(program).unwrap_or_else(|e| panic!("{}: {e}", program.display()));
        format!("{}-{}.{:09}", meta.len(), meta.mtime(), meta.mtime_nsec())
    };
    let name = built.file_name().and_then(|n| n.to_str()).expect("a program's name");
    let key = build(built);
    // On APFS the copy is a clone: quick, and no space of its own.
    install(name, &key, dest, |copy| {
        std::fs::copy(built, copy).unwrap_or_else(|e| panic!("copy {}: {e}", built.display()));
        // The copy keeps the mtime. Another build's bytes must not stay under this one's key.
        assert!(build(copy) == key, "{} was built again while its tests ran", built.display());
    });
}

/// Link at `dest` a copy of `name` whose content is `key`'s, made by `write`
/// when a test holds every one there is.
fn install(name: &str, key: &str, dest: &Path, write: impl Fn(&Path)) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("programs").join(name);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    // A file's lock, not a mutex: test programs run side by side share the copies too.
    let lock = File::create(dir.join(".lock")).expect("the copies' lock file");
    lock.lock().expect("lock the copies");
    link(&free_copy(&dir, key, Path::new(dest.file_name().expect("a file name")), write), dest);
    // Not left to the drop: a child that another thread is starting holds the descriptor until its exec.
    lock.unlock().expect("unlock the copies");
}

/// The first `<dir>/<key>.<n>/<file>` no test holds; the caller has the
/// lock. A copy has the file name it is installed under because macOS may
/// name a running program, or an open file, by any of its links
/// (`proc_pidpath`, `lsof`).
fn free_copy(dir: &Path, key: &str, file: &Path, write: impl Fn(&Path)) -> PathBuf {
    let mut n = 0;
    loop {
        let copy = dir.join(format!("{key}.{n}")).join(file);
        match std::fs::metadata(&copy) {
            Ok(meta) if meta.nlink() == 1 || !cfg!(target_os = "macos") => return copy,
            Ok(_) => n += 1,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                remove_older(dir, key);
                let part = dir.join(".part");
                write(&part);
                std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o755)).expect("chmod a copy");
                std::fs::create_dir_all(copy.parent().expect("the copy's folder")).expect("mkdir the copy's folder");
                std::fs::rename(&part, &copy).expect("install a copy");
                return copy;
            }
            Err(e) => panic!("{}: {e}", copy.display()),
        }
    }
}

/// Remove the copies of older builds and scripts that no test holds, so that
/// `target/tmp` does not grow with every build.
fn remove_older(dir: &Path, key: &str) {
    let list = |dir: &Path| std::fs::read_dir(dir).expect("list the copies").flatten().map(|e| e.path()).collect::<Vec<_>>();
    for old in list(dir) {
        if !old.is_dir() || old.file_name().is_some_and(|n| n.to_string_lossy().starts_with(key)) {
            continue;
        }
        for copy in list(&old) {
            if std::fs::metadata(&copy).is_ok_and(|m| m.nlink() == 1) {
                std::fs::remove_file(&copy).expect("remove an older copy");
            }
        }
        // It stays while a test holds a copy in it.
        let _ = std::fs::remove_dir(&old);
    }
}

/// `from` hard-linked at `dest`, or copied with its mode on another filesystem.
fn link(from: &Path, dest: &Path) {
    if let Err(e) = std::fs::hard_link(from, dest) {
        // A copy would write over the program that is there.
        assert!(e.kind() != ErrorKind::AlreadyExists, "{} is there already", dest.display());
        std::fs::copy(from, dest).unwrap_or_else(|e| panic!("copy {} to {}: {e}", from.display(), dest.display()));
    }
}
