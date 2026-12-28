//! The messenger's log for CloudWatch: one JSON object a line, in a file in memory that the server's log program follows.
//! It is the third copy of what S3 and the table hold, so a line that is lost here is lost nowhere else. A line never
//! holds a token, a link, a key or a refused text.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;

use serde_json::{Map, Value};

/// The longest line, which the server's log program still sends whole.
pub const LINE_MAX: usize = 245_760;
/// The file, and the one before it, each end at this size.
pub const FILE_MAX: u64 = 1_572_864;
/// Lines that wait for the writer: so many, and of so many bytes.
const QUEUE_LINES: usize = 512;
const QUEUE_BYTES: usize = 524_288;
/// All of it at most: both files, which lie in memory too, the queue, and the line at work with its JSON.
pub const MEMORY_MAX: usize = 2 * FILE_MAX as usize + QUEUE_BYTES + 2 * LINE_MAX;
/// Read by the log program, by its group.
const MODE: u32 = 0o640;

/// The log. Cheap to clone; writing never waits for anybody.
#[derive(Clone)]
pub struct Log {
    /// Each line with its [`weight`].
    queue: SyncSender<(Map<String, Value>, usize)>,
    /// The weight of all that waits.
    waiting: Arc<AtomicUsize>,
    dropped: Arc<AtomicU64>,
}

impl Log {
    /// The log at `path`, mode 0640, whatever the umask: the log program reads it by its group.
    /// What a former process wrote stays, and goes on. The writer is a thread of its own, which ends with the last `Log`.
    pub fn open(path: &Path) -> io::Result<Log> {
        let mut files = Files { path: path.to_path_buf(), now: Some(open(path)?) };
        let (queue, lines) = sync_channel(QUEUE_LINES);
        let log = Log { queue, waiting: Arc::default(), dropped: Arc::default() };
        let (waiting, dropped) = (Arc::clone(&log.waiting), Arc::clone(&log.dropped));
        std::thread::Builder::new().name("messenger-log".into()).spawn(move || write_all(&mut files, &lines, &waiting, &dropped))?;
        Ok(log)
    }

    /// One line, with `ts` and `ev` set by the caller. A `text` that does not fit is cut at a character and gets
    /// `"cut":true`. Too many lines waiting: this one is dropped and counted.
    pub fn write(&self, line: Map<String, Value>) {
        let weight = line.values().map(weight).sum();
        let before = self.waiting.fetch_add(weight, Ordering::SeqCst);
        if before + weight > QUEUE_BYTES || self.queue.try_send((line, weight)).is_err() {
            self.waiting.fetch_sub(weight, Ordering::SeqCst);
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Lines that were not written.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::SeqCst)
    }
}

/// About the memory of a value: its texts, a little for each value, and what a map takes, however little is in it.
fn weight(value: &Value) -> usize {
    64 + match value {
        Value::String(text) => text.len(),
        Value::Array(all) => all.iter().map(weight).sum(),
        Value::Object(all) => 640 + all.values().map(weight).sum::<usize>(),
        _ => 0,
    }
}

/// The writer's thread.
fn write_all(files: &mut Files, lines: &Receiver<(Map<String, Value>, usize)>, waiting: &AtomicUsize, dropped: &AtomicU64) {
    let mut fault = false;
    for (line, weight) in lines {
        let written = match fitted(line) {
            Some(line) => files.append(&line),
            None => Err(io::Error::new(io::ErrorKind::InvalidData, "a line is too long without its text")),
        };
        waiting.fetch_sub(weight, Ordering::SeqCst);
        if let Err(e) = &written {
            dropped.fetch_add(1, Ordering::SeqCst);
            if !fault {
                // The first of a row alone, so that a full folder does not fill the journal too.
                tracing::error!("messenger: its log: {e}");
            }
        }
        fault = written.is_err();
    }
}

/// The line's bytes with its `\n`, at most [`LINE_MAX`]: its `text` cut if need be. None if that is not enough.
fn fitted(mut line: Map<String, Value>) -> Option<Vec<u8>> {
    let bytes = bytes_of(&line)?;
    if bytes.len() <= LINE_MAX {
        return Some(bytes);
    }
    drop(bytes);
    let Some(Value::String(mut text)) = line.insert("text".into(), "".into()) else { return None };
    line.insert("cut".into(), true.into());
    let room = LINE_MAX.checked_sub(bytes_of(&line)?.len())?;
    text.truncate(fitting(&text, room));
    line.insert("text".into(), text.into());
    bytes_of(&line)
}

fn bytes_of(line: &Map<String, Value>) -> Option<Vec<u8>> {
    let mut bytes = serde_json::to_vec(line).ok()?;
    bytes.push(b'\n');
    Some(bytes)
}

/// How much of `text`, from its beginning, takes at most `room` bytes in JSON.
fn fitting(text: &str, room: usize) -> usize {
    let mut left = room;
    for (at, c) in text.char_indices() {
        let size = match c {
            '"' | '\\' | '\u{8}' | '\t' | '\n' | '\u{c}' | '\r' => 2,
            '\0'..='\u{1f}' => 6,
            _ => c.len_utf8(),
        };
        match left.checked_sub(size) {
            Some(rest) => left = rest,
            None => return at,
        }
    }
    text.len()
}

/// The file, and the way to the one before it.
struct Files {
    path: PathBuf,
    /// The open file and its size. None after a fault: the next line opens it anew.
    now: Option<(File, u64)>,
}

impl Files {
    /// One line, whole or not at all.
    fn append(&mut self, line: &[u8]) -> io::Result<()> {
        let (mut file, mut size) = match self.now.take() {
            Some(now) => now,
            None => open(&self.path)?,
        };
        if size > 0 && size + line.len() as u64 > FILE_MAX {
            let mut older = self.path.clone().into_os_string();
            older.push(".1");
            fs::rename(&self.path, older)?;
            (file, size) = open(&self.path)?;
        }
        if let Err(e) = file.write_all(line) {
            // A full folder can take a part of it: away with that, or the next line would stand behind half a one.
            let _ = file.set_len(size);
            return Err(e);
        }
        self.now = Some((file, size + line.len() as u64));
        Ok(())
    }
}

/// The file at `path` to write on at its end, and its size.
fn open(path: &Path) -> io::Result<(File, u64)> {
    let file = OpenOptions::new().append(true).create(true).mode(MODE).open(path)?;
    // The umask took the group's right away from a new file.
    file.set_permissions(Permissions::from_mode(MODE))?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{Duration, Instant};

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().expect("an object")
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("a file").permissions().mode() & 0o7777
    }

    /// Waits until the writer has done all that was given to it.
    fn settle(log: &Log) {
        let at = Instant::now();
        while log.waiting.load(Ordering::SeqCst) > 0 {
            assert!(at.elapsed() < Duration::from_secs(20), "the writer hangs");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn lines(path: &Path) -> Vec<Value> {
        let text = fs::read_to_string(path).expect("a file");
        assert!(text.is_empty() || text.ends_with('\n'));
        text.lines().map(|line| serde_json::from_str(line).expect("json")).collect()
    }

    #[test]
    fn a_line_is_one_json_object_and_a_former_runs_lines_stay() {
        let dir = tempfile::tempdir().expect("a folder");
        let path = dir.path().join("messenger.log");
        let first = json!({"ts": 1, "ev": "message", "text": "a\nb\r\n\u{2028}\"", "to": ["vm-1"]});
        let log = Log::open(&path).expect("a log");
        log.clone().write(map(first.clone()));
        settle(&log);
        drop(log);
        fs::set_permissions(&path, Permissions::from_mode(0o600)).expect("a mode");
        let log = Log::open(&path).expect("a log");
        assert_eq!(mode(&path), 0o640, "also of a file that was there");
        log.write(map(json!({"ts": 2, "ev": "step"})));
        settle(&log);
        assert_eq!(lines(&path), [first, json!({"ts": 2, "ev": "step"})]);
        assert_eq!(log.dropped(), 0);
    }

    /// The file that a child of a test writes; none in the test itself.
    const CHILDS_FILE: &str = "AI_ENV_RELAY_TEST_CHILDS_LOG";

    /// Runs the test `name` once more in a process of its own, after `setup`, which is a matter of whole processes.
    fn child(name: &str, setup: &str, path: &Path) {
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("{setup}; exec \"$0\" --exact messenger::log::tests::{name}")])
            .arg(std::env::current_exe().expect("this program"))
            .env(CHILDS_FILE, path)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("it runs");
        assert!(status.success());
    }

    #[test]
    fn its_mode_is_0640_whatever_the_umask() {
        if let Some(path) = std::env::var_os(CHILDS_FILE) {
            let mut files = Files { path: path.into(), now: None };
            files.append(&vec![b'x'; FILE_MAX as usize]).expect("written");
            return files.append(b"y").expect("written");
        }
        let dir = tempfile::tempdir().expect("a folder");
        let path = dir.path().join("messenger.log");
        child("its_mode_is_0640_whatever_the_umask", "umask 0077", &path);
        assert_eq!((mode(&path), mode(&dir.path().join("messenger.log.1"))), (0o640, 0o640));
    }

    /// The child may write files of a few blocks only, so its last line is cut in the middle, as by a full folder.
    #[test]
    fn a_line_that_was_half_written_is_taken_back() {
        let line = "x".repeat(299) + "\n";
        if let Some(path) = std::env::var_os(CHILDS_FILE) {
            let mut files = Files { path: path.into(), now: None };
            assert!((0..100).any(|_| files.append(line.as_bytes()).is_err()));
            assert!(files.now.is_none(), "it is opened anew");
            return;
        }
        let dir = tempfile::tempdir().expect("a folder");
        let path = dir.path().join("messenger.log");
        child("a_line_that_was_half_written_is_taken_back", "trap '' XFSZ; ulimit -f 4", &path);
        let text = fs::read_to_string(&path).expect("a file");
        assert!(text.len() >= 1_800 && text == line.repeat(text.len() / 300), "{} bytes", text.len());
    }

    #[test]
    fn a_text_that_does_not_fit_is_cut_at_a_character() {
        for part in ["a", "\u{e4}", "\u{1f980}", "\"", "\n", "\u{1}", "\u{7f}", "a\u{1}\u{1f980}\\"] {
            let whole = part.repeat(300_000);
            for more in ["", "k", "kk", "kkk", "kkkk", "kkkkk"] {
                let bytes = fitted(map(json!({"ev": "message", "key": more, "text": whole}))).expect("a line");
                assert!(bytes.len() <= LINE_MAX && bytes.len() > LINE_MAX - 6, "{part:?}: {}", bytes.len());
                let line: Value = serde_json::from_slice(&bytes).expect("json");
                assert_eq!((&line["cut"], &line["key"]), (&json!(true), &json!(more)));
                assert!(whole.starts_with(line["text"].as_str().expect("a text")));
            }
        }
        // The longest line that fits is as it was.
        let around = bytes_of(&map(json!({"text": ""}))).expect("json").len();
        let fits = map(json!({"text": "a".repeat(LINE_MAX - around)}));
        assert_eq!(fitted(fits.clone()), bytes_of(&fits));
        assert!(fitted(map(json!({"text": "a".repeat(LINE_MAX - around + 1)}))).is_some_and(|b| b.len() == LINE_MAX));
        assert_eq!(fitted(map(json!({"text": "a", "to": "a".repeat(LINE_MAX)}))), None);
        assert_eq!(fitted(map(json!({"to": "a".repeat(LINE_MAX)}))), None);
    }

    /// Every character's size in JSON is what serde_json makes of it.
    #[test]
    fn the_size_of_each_character_is_known() {
        for c in (0..0x3000).chain(0x1_f980..0x1_f990).filter_map(char::from_u32) {
            let size = serde_json::to_string(&c.to_string()).expect("json").len() - 2;
            assert_eq!((fitting(&c.to_string(), size), fitting(&c.to_string(), size - 1)), (c.len_utf8(), 0), "{c:?}");
        }
    }

    /// Two files, each at most 1.5 MiB, and no line is split or lost between them.
    #[test]
    fn a_full_file_becomes_the_older_one() {
        let dir = tempfile::tempdir().expect("a folder");
        let (path, older) = (dir.path().join("messenger.log"), dir.path().join("messenger.log.1"));
        let log = Log::open(&path).expect("a log");
        let text = "x".repeat(100_000);
        for n in 0..50 {
            log.write(map(json!({"n": n, "text": text})));
            settle(&log);
        }
        assert_eq!(log.dropped(), 0);
        let of = |path: &Path| lines(path).iter().map(|line| line["n"].as_u64().expect("a number")).collect::<Vec<_>>();
        assert_eq!((of(&older), of(&path)), ((30..45).collect(), (45..50).collect()));
        assert_eq!(fs::read_dir(dir.path()).expect("a folder").count(), 2);
        // The size of a file that was there counts too.
        drop(log);
        let log = Log::open(&path).expect("a log");
        for n in 50..61 {
            log.write(map(json!({"n": n, "text": text})));
            settle(&log);
        }
        assert_eq!((of(&older), of(&path)), ((45..60).collect(), vec![60]));
    }

    /// Nobody waits for the writer: what its queue does not take is dropped and counted.
    #[test]
    fn a_queue_that_is_full_drops_the_line() {
        // No writer, so nothing leaves.
        let (queue, lines) = sync_channel(QUEUE_LINES);
        let log = Log { queue, waiting: Arc::default(), dropped: Arc::default() };
        for _ in 0..3 {
            log.write(map(json!({"text": "x".repeat(200_000)})));
        }
        assert_eq!((log.dropped(), lines.try_iter().count()), (1, 2), "512 KiB");
        log.waiting.store(0, Ordering::SeqCst);
        for _ in 0..600 {
            log.write(map(json!({"ev": "x"})));
        }
        assert_eq!((log.dropped(), lines.try_iter().count()), (1 + 88, 512), "512 lines");
        let waits = log.waiting.load(Ordering::SeqCst);
        drop(lines);
        log.write(map(json!({"ev": "x"})));
        assert_eq!((log.dropped(), log.waiting.load(Ordering::SeqCst)), (90, waits), "a writer that is gone");
    }

    /// A line that cannot be written is counted, leaves no half of itself, and the next one tries again.
    #[test]
    fn a_broken_folder_costs_lines_and_nothing_else() {
        let dir = tempfile::tempdir().expect("a folder");
        assert!(Log::open(dir.path()).is_err() && Log::open(&dir.path().join("no/messenger.log")).is_err());
        let path = dir.path().join("messenger.log");
        let log = Log::open(&path).expect("a log");
        // It cannot be moved out of the way: a folder with something in it has that name.
        let older = dir.path().join("messenger.log.1");
        fs::create_dir_all(older.join("x")).expect("a folder");
        let text = "x".repeat(150_000);
        for n in 0..12 {
            log.write(map(json!({"n": n, "text": text})));
            settle(&log);
        }
        assert_eq!((log.dropped(), lines(&path).len()), (2, 10));
        fs::remove_dir_all(&older).expect("removed");
        log.write(map(json!({"n": 12})));
        log.write(map(json!({"n": 13, "text": text})));
        settle(&log);
        assert_eq!((log.dropped(), lines(&older).len(), lines(&path).len()), (2, 11, 1));
        // The file is gone with its folder, and comes back with it.
        drop(dir);
        fs::create_dir_all(path.parent().expect("a folder")).expect("a folder");
        for _ in 0..12 {
            log.write(map(json!({"n": 14, "text": text})));
            settle(&log);
        }
        assert!(log.dropped() > 2 && !lines(&path).is_empty());
        fs::remove_dir_all(path.parent().expect("a folder")).expect("removed");
    }
}
