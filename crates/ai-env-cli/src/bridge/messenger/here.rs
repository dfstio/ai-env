//! The files of an agent whose program runs on this computer (`ai-env msg`): its project folder, and its download folder
//! `~/.ai-env-messages/NAME/`.
//!
//! - A path is judged by where it really leads, and then by the file that was opened there: no link, device or pipe, and
//!   no other name of the project's `.env`.
//! - A file is read once to measure and to search it, and once more to send it. In between it has to stay the same.
//! - A received file gets its name only when all of it is there, and never the place of another one.
use super::client::{measure, Failure};
use super::place::{is_env_file, Found, Incoming, Place, Step, FOLDER};
use ai_env_messenger::limits::FILE_BYTES_MAX;
use sha2::{Digest as _, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tempfile::TempPath;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// The longest path that is tried.
const PATH_MAX: usize = 1_024;

/// The files of the agent `name` on this computer.
pub struct Here {
    /// The project folder, all links resolved. None where the home folder would be it: that is no project, and much of it
    /// is not for other agents.
    project: Option<PathBuf>,
    /// The home folder, all links resolved.
    home: PathBuf,
    name: String,
    /// What each path was when it was looked at.
    seen: RefCell<HashMap<String, Stamp>>,
}

/// Which file it is, and how it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

impl Stamp {
    fn of(meta: &Metadata) -> Stamp {
        Stamp { device: meta.dev(), inode: meta.ino(), size: meta.size(), changed: (meta.mtime(), meta.mtime_nsec()) }
    }

    fn same_file(&self, other: &Stamp) -> bool {
        (self.device, self.inode) == (other.device, other.inode)
    }
}

fn no<T>(why: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::here(why))
}

impl Here {
    /// For the agent `name` that works in the folder `at`: its git checkout is the project, else the folder itself.
    pub fn new(name: &str, home: &Path, at: &Path) -> Result<Here, Failure> {
        let real = |path: &Path| path.canonicalize().map_err(|e| Failure::here(format!("{}: {e}", path.display())));
        let (home, at) = (real(home)?, real(at)?);
        let checkout = at.ancestors().find(|folder| folder.join(".git").symlink_metadata().is_ok());
        let project = checkout.into_iter().chain([at.as_path()]).find(|folder| !home.starts_with(folder)).map(Path::to_path_buf);
        Ok(Here { project, home, name: name.to_string(), seen: RefCell::default() })
    }

    fn downloads(&self) -> PathBuf {
        self.home.join(FOLDER).join(&self.name)
    }

    /// Where `given` really leads, when a file there may be sent.
    fn real(&self, given: &str) -> Result<PathBuf, Failure> {
        if given.is_empty() || given.len() > PATH_MAX {
            return no("`files` holds something that is no path");
        }
        let path = match &self.project {
            Some(project) => project.join(given),
            None => PathBuf::from(given),
        };
        let real = match path.canonicalize() {
            Ok(real) if path.is_absolute() => real,
            Ok(_) => return no("this program was started in the home folder, which is no project: start it in the project folder"),
            Err(e) if e.kind() == ErrorKind::NotFound => return no(format!("there is no file {given:?}: a relative path starts in the project folder")),
            Err(e) => return no(format!("the file {given:?} cannot be opened: {e}")),
        };
        let inside = |folder: &Path| real != folder && real.starts_with(folder);
        if !self.project.as_deref().is_some_and(inside) && !inside(&self.downloads()) {
            return no(format!("the file {given:?} is neither in the project folder nor in the messenger's download folder, so it is not sent. If it may be sent, copy it into the project first"));
        }
        // The name that was given counts too: a `.env.local` can lead to a file of another name.
        if [real.as_path(), Path::new(given)].into_iter().any(|path| path.file_name().and_then(|name| name.to_str()).is_some_and(is_env_file)) {
            return no(format!("the file {given:?} is a .env file, which holds secrets: it is never sent"));
        }
        Ok(real)
    }

    /// `real`, opened, when it still is an ordinary file at this place and no other name of the project's `.env`.
    fn opened(&self, given: &str, real: &Path) -> Result<(File, Stamp), Failure> {
        let bad = |e: std::io::Error| Failure::here(format!("the file {given:?} cannot be opened: {e}"));
        // Asked before it is opened, because opening a pipe or a device can do something.
        if !real.symlink_metadata().map_err(bad)?.is_file() {
            return no(format!("{given:?} is no ordinary file, so it is not sent"));
        }
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(real).map_err(bad)?;
        let meta = file.metadata().map_err(bad)?;
        let stamp = Stamp::of(&meta);
        // A folder of the path may have become a link since the path was resolved.
        let still = real.canonicalize().is_ok_and(|now| now == real) && real.symlink_metadata().is_ok_and(|now| Stamp::of(&now).same_file(&stamp));
        if !meta.is_file() || !still {
            return no(format!("the file {given:?} was exchanged while it was opened, so it is not sent"));
        }
        let env = self.project.as_ref().and_then(|project| project.join(".env").metadata().ok());
        if env.is_some_and(|env| Stamp::of(&env).same_file(&stamp)) {
            return no(format!("the file {given:?} is the project's .env under another name: it is never sent"));
        }
        Ok((file, stamp))
    }

    async fn judge(&self, given: &str) -> Result<Found, Failure> {
        let real = self.real(given)?;
        let (file, stamp) = self.opened(given, &real)?;
        if stamp.size == 0 {
            return no(format!("the file {given:?} is empty, so it is not sent"));
        }
        if stamp.size > FILE_BYTES_MAX {
            return no(format!("the file {given:?} is larger than {} MB, so it is not sent", FILE_BYTES_MAX / 1_000_000));
        }
        let (Some(path), Some(name)) = (real.to_str(), real.file_name().and_then(|name| name.to_str())) else {
            return no(format!("the path of the file {given:?} is not UTF-8, so it is not sent"));
        };
        let mut body = tokio::fs::File::from_std(file);
        let file = measure(name, &mut body).await?;
        let after = body.metadata().await.map_err(|e| Failure::here(format!("the file {given:?} cannot be read: {e}")))?;
        if Stamp::of(&after) != stamp || file.size != stamp.size {
            return no(format!("the file {given:?} changed while it was read: call send again when it is finished"));
        }
        self.seen.borrow_mut().insert(path.to_string(), stamp);
        Ok(Found { file, path: path.to_string(), searched: true })
    }

    fn open_again(&self, found: &Found) -> Result<File, Failure> {
        let (file, stamp) = self.opened(&found.path, Path::new(&found.path))?;
        if self.seen.borrow().get(&found.path) != Some(&stamp) {
            return no(format!("the file {:?} changed since it was looked at: call send again when it is finished", found.path));
        }
        Ok(file)
    }

    /// The download folder of message `number`. Each folder below the home folder is one of this user's own, for him alone,
    /// and no link; it is made when it is missing.
    fn folder(&self, number: u64) -> Result<PathBuf, Failure> {
        let owner = self.home.metadata().map_err(|e| Failure::here(format!("{}: {e}", self.home.display())))?.uid();
        let mut path = self.home.clone();
        for part in [FOLDER, &self.name, &number.to_string()] {
            path.push(part);
            let bad = |e: std::io::Error| Failure::here(format!("the download folder {} cannot be made: {e}", path.display()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(bad(e)),
                _ => {}
            }
            let meta = path.symlink_metadata().map_err(bad)?;
            if !meta.is_dir() || meta.uid() != owner {
                return no(format!("{} is no folder of this user's own, so nothing is saved there: the owner has to look at it", path.display()));
            }
            if meta.mode() & 0o077 != 0 {
                std::fs::set_permissions(&path, Permissions::from_mode(0o700)).map_err(bad)?;
            }
        }
        Ok(path)
    }

    async fn is_there(&self, number: u64, name: &str, sha256: &str) -> Result<Option<String>, Failure> {
        held(&self.folder(number)?.join(name), sha256).await
    }

    fn begin(&self, number: u64, name: &str, size: u64, sha256: &str) -> Result<Box<dyn Incoming>, Failure> {
        let folder = self.folder(number)?;
        let bad = |e: std::io::Error| Failure::here(format!("nothing can be written into {}: {e}", folder.display()));
        // Readable by this user alone, and removed when it is dropped.
        let (file, temp) = tempfile::Builder::new().prefix(".").suffix(".part").tempfile_in(&folder).map_err(bad)?.into_parts();
        Ok(Box::new(Part { file: tokio::fs::File::from_std(file), temp, path: folder.join(name), written: 0, hash: Sha256::new(), size, sha256: sha256.to_string() }))
    }
}

/// `path` when it holds a file of this SHA-256, none when nothing is there.
async fn held(path: &Path, sha256: &str) -> Result<Option<String>, Failure> {
    let bad = |e: std::io::Error| Failure::here(format!("{} cannot be read: {e}", path.display()));
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(bad(e)),
    };
    let meta = file.metadata().map_err(bad)?;
    let mut hash = Sha256::new();
    if meta.is_file() && meta.len() <= FILE_BYTES_MAX {
        let (mut file, mut piece) = (tokio::fs::File::from_std(file).take(FILE_BYTES_MAX), vec![0u8; 65_536]);
        loop {
            match file.read(&mut piece).await.map_err(bad)? {
                0 => break,
                n => hash.update(&piece[..n]),
            }
        }
        if hex::encode(hash.finalize()) == sha256 {
            return Ok(Some(path.to_string_lossy().into_owned()));
        }
    }
    no(format!("{} is there already with another content and is not overwritten: move it away, then call get again", path.display()))
}

impl Place for Here {
    fn look<'a>(&'a self, path: &'a str) -> Step<'a, Found> {
        Box::pin(self.judge(path))
    }

    fn open<'a>(&'a self, found: &'a Found) -> Step<'a, Box<dyn AsyncRead + Send + Unpin>> {
        Box::pin(async { Ok(Box::new(tokio::fs::File::from_std(self.open_again(found)?)) as Box<dyn AsyncRead + Send + Unpin>) })
    }

    fn there<'a>(&'a self, number: u64, name: &'a str, sha256: &'a str) -> Step<'a, Option<String>> {
        Box::pin(self.is_there(number, name, sha256))
    }

    fn create<'a>(&'a self, number: u64, name: &'a str, size: u64, sha256: &'a str) -> Step<'a, Box<dyn Incoming>> {
        Box::pin(async move { self.begin(number, name, size, sha256) })
    }
}

/// A file on its way into the download folder, under a name of its own.
struct Part {
    file: tokio::fs::File,
    temp: TempPath,
    path: PathBuf,
    written: u64,
    hash: Sha256,
    size: u64,
    sha256: String,
}

impl AsyncWrite for Part {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, piece: &[u8]) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        let n = ready!(Pin::new(&mut me.file).poll_write(cx, piece))?;
        me.hash.update(&piece[..n]);
        me.written += n as u64;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_shutdown(cx)
    }
}

impl Incoming for Part {
    fn keep(self: Box<Self>) -> Step<'static, String> {
        Box::pin(async move {
            let Part { mut file, temp, path, written, hash, size, sha256 } = *self;
            let bad = |e: std::io::Error| Failure::here(format!("{} cannot be written: {e}", path.display()));
            file.flush().await.map_err(bad)?;
            if written != size || hex::encode(hash.finalize()) != sha256 {
                return no(format!("what came for {} is not what was announced: it was not kept", path.display()));
            }
            file.sync_all().await.map_err(bad)?;
            match temp.persist_noclobber(&path) {
                Ok(()) => Ok(path.to_string_lossy().into_owned()),
                // Another call was faster.
                Err(e) if e.error.kind() == ErrorKind::AlreadyExists => held(&path, &sha256).await?.ok_or_else(|| bad(e.error)),
                Err(e) => Err(bad(e.error)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tools::rig::with_a_secret;
    use super::*;
    use crate::temp_values::random_bytes;
    use ai_env_messenger::wire::Code;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    /// A home folder with a project in it, which has a folder `src` and a `.env`.
    struct World {
        _dir: TempDir,
        home: PathBuf,
        project: PathBuf,
    }

    fn world() -> World {
        let dir = TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap().join("home");
        let project = home.join("work/project");
        fs::create_dir_all(project.join("src")).unwrap();
        fs::create_dir(project.join(".git")).unwrap();
        fs::write(project.join(".env"), "PLAIN=1\n").unwrap();
        World { _dir: dir, home, project }
    }

    impl World {
        fn here(&self) -> Here {
            Here::new("lead", &self.home, &self.project).unwrap()
        }

        fn put(&self, path: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
            let path = self.project.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            path
        }
    }

    async fn refused(here: &Here, path: &str) -> String {
        here.look(path).await.err().unwrap_or_else(|| panic!("{path} may be sent")).text
    }

    async fn bytes(mut from: Box<dyn AsyncRead + Send + Unpin>) -> Vec<u8> {
        let mut all = Vec::new();
        from.read_to_end(&mut all).await.unwrap();
        all
    }

    fn sha256(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[tokio::test]
    async fn a_file_of_the_project_is_measured_searched_and_opened_again() {
        let (w, data) = (world(), random_bytes(200_000));
        let real = w.put("src/a b.bin", &data);
        w.put("src/deep/x.txt", "x");
        symlink("src", w.project.join("link")).unwrap();
        let here = w.here();
        for path in ["src/a b.bin", "./src/../src/a b.bin", "link/a b.bin", real.to_str().unwrap()] {
            let found = here.look(path).await.unwrap();
            assert_eq!((found.path.as_str(), found.searched, found.file.name.as_str(), found.file.size, &found.file.sha256), (real.to_str().unwrap(), true, "a b.bin", 200_000, &sha256(&data)));
            assert!(bytes(here.open(&found).await.unwrap()).await == data);
        }
        // Started deeper in it, the project is the same: its checkout.
        let deeper = Here::new("lead", &w.home, &w.project.join("src/deep")).unwrap();
        assert_eq!(deeper.look("src/deep/x.txt").await.unwrap().file.size, 1);
        // Without a checkout it is the folder itself.
        fs::remove_dir(w.project.join(".git")).unwrap();
        let folder = Here::new("lead", &w.home, &w.project.join("src/deep")).unwrap();
        assert!(folder.look("x.txt").await.is_ok() && refused(&folder, "../a b.bin").await.contains("neither in the project folder"));
    }

    #[tokio::test]
    async fn nothing_outside_the_project_is_sent_by_no_way() {
        let w = world();
        fs::write(w.home.join("work/other.txt"), "x").unwrap();
        fs::create_dir(w.home.join("work/project-2")).unwrap();
        fs::write(w.home.join("work/project-2/a.txt"), "x").unwrap();
        symlink("../other.txt", w.project.join("link.txt")).unwrap();
        symlink("..", w.project.join("up")).unwrap();
        let here = w.here();
        let whole = w.home.join("work/other.txt");
        for path in ["../other.txt", "link.txt", "up/other.txt", "../project-2/a.txt", whole.to_str().unwrap(), "/etc/hosts", "/", ".", ""] {
            let why = refused(&here, path).await;
            assert!(why.contains("copy it into the project first") || path.is_empty() && why.contains("no path"), "{path}: {why}");
        }
        assert!(refused(&here, "src/none").await.contains("there is no file \"src/none\": a relative path starts in the project folder"));
        assert!(refused(&here, &"a/".repeat(4_000)).await.contains("no path") && refused(&here, "a\0b").await.contains("cannot be opened"));
    }

    /// A checkout of the home folder (dot files) would make all of it a project.
    #[tokio::test]
    async fn the_home_folder_is_no_project() {
        let w = world();
        fs::write(w.home.join("a.txt"), "x").unwrap();
        fs::create_dir(w.home.join(".git")).unwrap();
        for at in [w.home.as_path(), w.home.parent().unwrap(), Path::new("/")] {
            let here = Here::new("lead", &w.home, at).unwrap();
            assert!(refused(&here, "a.txt").await.contains("is no project") || refused(&here, "a.txt").await.contains("there is no file"));
            assert!(refused(&here, w.home.join("a.txt").to_str().unwrap()).await.contains("neither in the project folder"));
        }
        fs::remove_dir(w.project.join(".git")).unwrap();
        w.put("b.txt", "x");
        let here = w.here();
        assert!(here.look("b.txt").await.is_ok() && refused(&here, "../../a.txt").await.contains("neither"));
    }

    #[tokio::test]
    async fn an_env_file_is_never_sent_whatever_it_is_called() {
        let w = world();
        w.put(".env.local", "PLAIN=1\n");
        w.put("src/.ENV", "PLAIN=1\n");
        w.put(".env.example", "PLAIN=\n");
        symlink("../.env", w.project.join("src/settings")).unwrap();
        fs::hard_link(w.project.join(".env"), w.project.join("src/notes.txt")).unwrap();
        // A link of that name counts, whatever the file behind it is called.
        w.put("src/values.txt", "PLAIN=1\n");
        symlink("src/values.txt", w.project.join(".env.production")).unwrap();
        let here = w.here();
        for path in [".env", ".env.local", "src/.ENV", "src/settings", ".env.production", "src/../.env.production", ".env.production/."] {
            assert!(refused(&here, path).await.contains("is a .env file"), "{path}");
        }
        assert!(refused(&here, "src/notes.txt").await.contains("the project's .env under another name"));
        // The project's .env can itself be a link to where it is kept.
        fs::rename(w.project.join(".env"), w.project.join("src/kept")).unwrap();
        symlink("src/kept", w.project.join(".env")).unwrap();
        assert!(refused(&here, "src/kept").await.contains("the project's .env under another name"));
        assert!(here.look(".env.example").await.is_ok(), "an example holds none");
    }

    #[tokio::test]
    async fn only_an_ordinary_file_of_a_fair_size_without_a_secret_is_sent() {
        let w = world();
        w.put("empty", "");
        let secret = with_a_secret();
        w.put("notes.md", format!("{}{secret}\n", "a line\n".repeat(20_000)));
        fs::File::create(w.project.join("large")).unwrap().set_len(FILE_BYTES_MAX + 1).unwrap();
        assert!(std::process::Command::new("/usr/bin/mkfifo").arg(w.project.join("pipe")).status().unwrap().success());
        let here = w.here();
        for (path, says) in [("empty", "is empty"), ("large", "is larger than 100 MB"), ("pipe", "is no ordinary file"), ("src", "is no ordinary file")] {
            let why = tokio::time::timeout(std::time::Duration::from_secs(20), refused(&here, path)).await.unwrap();
            assert!(why.contains(says), "{path}: {why}");
        }
        let no = here.look("notes.md").await.err().unwrap();
        assert!(no.code == Some(Code::SecretFound) && no.text.contains("notes.md") && !no.text.contains(&secret[14..]), "{no:?}");
    }

    #[tokio::test]
    async fn a_file_that_changes_is_not_sent() {
        let w = world();
        let path = w.put("a.txt", "first");
        let here = w.here();
        let found = here.look("a.txt").await.unwrap();
        assert!(here.open(&found).await.is_ok());
        let changed = "changed since it was looked at";
        fs::write(&path, "other").unwrap();
        assert!(here.open(&found).await.err().unwrap().text.contains(changed), "the same size");
        let found = here.look("a.txt").await.unwrap();
        fs::write(w.project.join("b.txt"), "other").unwrap();
        fs::rename(w.project.join("b.txt"), &path).unwrap();
        assert!(here.open(&found).await.err().unwrap().text.contains(changed), "another file");
        // Written to all the time while it is read.
        w.put("busy", vec![b'\n'; 4_000_000]);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = std::thread::spawn({
            let (stop, path) = (stop.clone(), w.project.join("busy"));
            move || {
                use std::os::unix::fs::FileExt as _;
                let file = fs::OpenOptions::new().write(true).open(path).unwrap();
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    file.write_at(b" ", 0).unwrap();
                }
            }
        });
        let why = refused(&here, "busy").await;
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        writer.join().unwrap();
        assert!(why.contains("changed while it was read"), "{why}");
    }

    /// Between the look at the path and the opening, a folder of it can become a link.
    #[tokio::test]
    async fn a_path_that_leads_elsewhere_at_the_last_moment_is_not_followed() {
        let w = world();
        let real = w.put("src/a.txt", "x");
        let here = w.here();
        let found = here.look("src/a.txt").await.unwrap();
        fs::create_dir(w.home.join("private")).unwrap();
        fs::rename(&real, w.home.join("private/a.txt")).unwrap();
        fs::remove_dir(w.project.join("src")).unwrap();
        symlink(w.home.join("private"), w.project.join("src")).unwrap();
        assert!(here.opened("src/a.txt", &real).err().unwrap().text.contains("was exchanged while it was opened"));
        assert!(here.open(&found).await.is_err(), "the same file, by another way");
        fs::remove_file(w.project.join("src")).unwrap();
        fs::create_dir(w.project.join("src")).unwrap();
        symlink(w.home.join("private/a.txt"), &real).unwrap();
        assert!(here.opened("src/a.txt", &real).err().unwrap().text.contains("no ordinary file"));
    }

    // ---- the download folder --------------------------------------------------------------------

    async fn save(here: &Here, name: &str, comes: &[u8], announced: &[u8]) -> Result<String, Failure> {
        let mut file = here.create(17, name, announced.len() as u64, &sha256(announced)).await?;
        for piece in comes.chunks(7_000) {
            file.write_all(piece).await.unwrap();
        }
        file.keep().await
    }

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn a_received_file_gets_its_name_when_all_of_it_is_there() {
        let (w, data) = (world(), random_bytes(100_000));
        let here = w.here();
        let folder = w.home.join(".ai-env-messages/lead/17");
        assert_eq!(here.there(17, "file-1.bin", &sha256(&data)).await.unwrap(), None);
        let mut half = here.create(17, "file-1.bin", 100_000, &sha256(&data)).await.unwrap();
        half.write_all(&data[..50_000]).await.unwrap();
        half.flush().await.unwrap();
        assert!(names(&folder).len() == 1 && !folder.join("file-1.bin").exists());
        drop(half);
        assert!(names(&folder).is_empty(), "a transfer that was cut leaves nothing");
        for comes in [&data[..99_999], &random_bytes(100_000)] {
            assert!(save(&here, "file-1.bin", comes, &data).await.unwrap_err().text.contains("it was not kept"));
        }
        assert!(names(&folder).is_empty());
        let path = save(&here, "file-1.bin", &data, &data).await.unwrap();
        assert_eq!((path.as_str(), names(&folder)), (folder.join("file-1.bin").to_str().unwrap(), vec!["file-1.bin".to_string()]));
        assert_eq!(here.there(17, "file-1.bin", &sha256(&data)).await.unwrap(), Some(path.clone()));
        assert!(fs::read(&path).unwrap() == data);
        for (path, mode) in [(Path::new(&path), 0o600), (&folder, 0o700), (folder.parent().unwrap(), 0o700), (folder.parent().unwrap().parent().unwrap(), 0o700)] {
            assert_eq!(path.metadata().unwrap().mode() & 0o777, mode, "{}", path.display());
        }
        // It can be sent on, by its owner's agent alone.
        assert_eq!(here.look(&path).await.unwrap().file.size, 100_000);
        assert!(refused(&Here::new("vm-1", &w.home, &w.project).unwrap(), &path).await.contains("neither in the project folder"));
    }

    #[tokio::test]
    async fn a_file_that_is_there_is_never_replaced() {
        let w = world();
        let here = w.here();
        let folder = w.home.join(".ai-env-messages/lead/17");
        // Another call was faster: with the same content it is that file, with another it stays.
        let mut slow = here.create(17, "a.md", 4, &sha256(b"good")).await.unwrap();
        slow.write_all(b"good").await.unwrap();
        let path = save(&here, "a.md", b"good", b"good").await.unwrap();
        assert_eq!(slow.keep().await.unwrap(), path);
        fs::write(&path, "mine").unwrap();
        assert!(save(&here, "a.md", b"good", b"good").await.unwrap_err().text.contains("is not overwritten"));
        assert!(here.there(17, "a.md", &sha256(b"good")).await.unwrap_err().text.contains("is not overwritten"));
        assert_eq!((fs::read_to_string(&path).unwrap().as_str(), names(&folder)), ("mine", vec!["a.md".to_string()]));
        // Nor is what a link there leads to.
        fs::write(w.home.join("precious"), "p").unwrap();
        symlink(w.home.join("precious"), folder.join("b.md")).unwrap();
        assert!(here.there(17, "b.md", &sha256(b"p")).await.is_err() && save(&here, "b.md", b"good", b"good").await.is_err());
        assert_eq!(fs::read_to_string(w.home.join("precious")).unwrap(), "p");
    }

    #[tokio::test]
    async fn a_download_folder_that_leads_elsewhere_is_not_used() {
        for at in [".ai-env-messages", ".ai-env-messages/lead", ".ai-env-messages/lead/17"] {
            let w = world();
            let (link, elsewhere) = (w.home.join(at), w.home.join("elsewhere"));
            fs::create_dir(&elsewhere).unwrap();
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            symlink(&elsewhere, &link).unwrap();
            assert!(save(&w.here(), "a", b"x", b"x").await.unwrap_err().text.contains("no folder of this user's own"), "{at}");
            assert!(w.here().there(17, "a", &sha256(b"x")).await.is_err() && names(&elsewhere).is_empty(), "{at}");
            fs::remove_file(&link).unwrap();
            fs::write(&link, "a file").unwrap();
            assert!(save(&w.here(), "a", b"x", b"x").await.is_err(), "{at}");
        }
        // One that others can read is closed first.
        let w = world();
        let folder = w.home.join(".ai-env-messages");
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, Permissions::from_mode(0o755)).unwrap();
        save(&w.here(), "a", b"x", b"x").await.unwrap();
        assert_eq!(folder.metadata().unwrap().mode() & 0o777, 0o700);
    }
}
