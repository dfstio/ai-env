//! The files of a chat that runs in a VM. Each step is one command of its own there: `python3` with the text of `vm_file.py`,
//! which keeps the rules, as the chat's agent and in the folder where its Claude runs (`agent::run_spawn_with`: the way of
//! `vm exec`).
//!
//! A file's bytes go through this process in pieces, both ways: none is ever whole in its memory, and none is on this Mac's
//! disk. A command runs on a task of its own and ends with whoever wanted it: a reader or a writer that is dropped ends it,
//! and so does [`SILENCE`]. What the VM says is not believed: this side checks sizes, hashes and names itself.
use super::client::Failure;
use super::place::{is_env_file, Found, Incoming, Place, Step, FOLDER};
use crate::bridge::agent::exec::{agent_env, spawn_env};
use crate::bridge::agent::{run_spawn_with, spawn_channels, ConsumerIo, SpawnEvent, SpawnInput, SpawnIo, SpawnOutcome, SpawnSpec, Start};
use crate::bridge::api::{EndpointClient, MicrovmApi, VmInfo};
use crate::bridge::errors::BridgeError;
use crate::bridge::relay::vm_env::vm_text;
use crate::bridge::vm::cmd::Ctx;
use crate::bridge::vm::registry::VmRow;
use crate::wire::frame::CHUNK_MAX;
use ai_env_messenger::limits::FILE_BYTES_MAX;
use ai_env_messenger::wire::{valid_file_name, valid_sha256, FileToUpload};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::Instant;

/// What runs in the VM.
const PROGRAM: &str = include_str!("vm_file.py");
/// Its exit when it refuses: the reason is its last line on stderr.
const REFUSED: i32 = 3;
/// A command on which nothing moves for this long is given up: the start, a piece of a file, or a short command's whole work.
const SILENCE: Duration = Duration::from_secs(60);
/// What a command that is given up may take to go, before nobody looks any more: the VM's own limits end it then.
const END_WAIT: Duration = Duration::from_secs(10);
/// The most of a short command's answer that is kept: a path of [`PATH_MAX`] bytes, each written as `\u00xx`.
const ANSWER_MAX: usize = 32 * 1024;
/// The most of its stderr that is kept, the end of it.
const STDERR_MAX: usize = 4 * 1024;
/// The longest path.
const PATH_MAX: usize = 4096;
/// The bytes on their way between a command and its reader or writer.
const PIPE: usize = 256 * 1024;

/// `python3`, or a test's own.
fn python() -> String {
    #[cfg(test)]
    if let Some(python) = tests::OWN_PYTHON.with_borrow(Clone::clone) {
        return python;
    }
    "python3".into()
}

type Session = Pin<Box<dyn Future<Output = Result<SpawnOutcome, BridgeError>>>>;

/// Where the files of one chat are: its VM, and in it the chat's checkout.
#[derive(Clone)]
pub struct VmFiles {
    /// Runs a command there, in the folder of the chat's Claude.
    run: Rc<dyn Fn(Vec<String>, SpawnIo) -> Session>,
    image: String,
    project: String,
}

impl std::fmt::Debug for VmFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VmFiles")
    }
}

impl VmFiles {
    /// For the tests of the link: a VM that answers nothing but its name.
    #[cfg(test)]
    pub(crate) fn refusing(vm: &'static str) -> VmFiles {
        let run = move |_: Vec<String>, _: SpawnIo| -> Session { Box::pin(std::future::ready(Err(BridgeError::Transport(vm.to_string())))) };
        VmFiles { run: Rc::new(run), image: String::new(), project: String::new() }
    }

    /// `project` and `dir`: `WorkspaceRef::vm_root` and `vm_cwd`.
    pub(crate) fn new<A: MicrovmApi + 'static, E: EndpointClient + 'static>(ctx: Ctx, api: Arc<A>, ep: Arc<E>, row: VmRow, vm: VmInfo, project: String, dir: String) -> VmFiles {
        let (image, ctx) = (row.image_version.clone(), Rc::new(ctx));
        let run = move |argv: Vec<String>, io: SpawnIo| -> Session {
            let (ctx, api, ep, row, vm, dir) = (Rc::clone(&ctx), Arc::clone(&api), Arc::clone(&ep), row.clone(), vm.clone(), dir.clone());
            Box::pin(async move {
                let env = agent_env(&ctx, &*api, &*ep, &row, Some(&vm)).map_err(BridgeError::Cli)?;
                let spec = SpawnSpec { argv, cwd: Some(dir), env: spawn_env(&ctx, &row, &[]), detach_grace_s: None, id: None, claude: Vec::new() };
                run_spawn_with(&env, Start::New(spec), io, None).await
            })
        };
        VmFiles { run: Rc::new(run), image, project }
    }
}

/// The files of the agent `name`, whose chat runs in a VM. The chat may move: each step goes to the VM it runs in then.
pub struct VmPlace {
    name: String,
    now: Box<dyn Fn() -> Option<VmFiles>>,
}

impl VmPlace {
    /// `now`: where the chat runs, `None` while it runs nowhere.
    pub fn new(name: &str, now: impl Fn() -> Option<VmFiles> + 'static) -> VmPlace {
        VmPlace { name: name.to_string(), now: Box::new(now) }
    }

    /// Starts `vm_file.py` with `args`. The command itself begins when `start` says so, and ends with what is returned here.
    fn command(&self, args: &[&str], start: impl Future<Output = bool> + 'static, stdin: Option<Fed>, stdout: Option<DuplexStream>) -> Result<Done, Failure> {
        let vm = (self.now)().ok_or_else(|| Failure::here("this chat runs in no VM at this moment: try again when it does"))?;
        let mut argv: Vec<String> = [&python(), "-I", "-c", PROGRAM, &vm.project, &self.name].map(str::to_string).to_vec();
        argv.extend(args.iter().map(|a| (*a).to_string()));
        let (done, end) = oneshot::channel();
        tokio::task::spawn_local(async move {
            if start.await {
                // A slot is enough: the session takes the next piece once the VM has room for it.
                let (io, ours) = spawn_channels(1);
                run((vm.run)(argv, io), ours, &vm.image, stdin, stdout, done).await;
            }
        });
        Ok(end)
    }

    /// The answer of a short command.
    async fn ask(&self, args: &[&str]) -> Result<Vec<u8>, Failure> {
        ended(self.command(args, std::future::ready(true), None, None)?.await)
    }

    /// The path that the VM names for the file `file` of message `number`: only one that ends as it has to.
    fn saved_as(&self, number: u64, file: &str) -> impl Fn(&[u8]) -> Result<Option<String>, Failure> {
        let end = format!("/{FOLDER}/{}/{number}/{file}", self.name);
        move |answer| {
            let Saved { path } = serde_json::from_slice(answer).map_err(|_| no_answer())?;
            match path {
                Some(path) if !path.starts_with('/') || !path.ends_with(&end) || vm_text(&path) != path => Err(no_answer()),
                path => Ok(path),
            }
        }
    }
}

/// What feeds a command: a file's bytes, and after them the word that this was all.
type Fed = (DuplexStream, oneshot::Receiver<()>);
/// How a command ended: what it printed, unless that went elsewhere. To drop this ends the command.
type Done = oneshot::Receiver<Result<Vec<u8>, Failure>>;
/// Reads a path out of a command's answer ([`VmPlace::saved_as`]).
type SavedAs = Box<dyn Fn(&[u8]) -> Result<Option<String>, Failure> + Send>;

fn ended(end: Result<Result<Vec<u8>, Failure>, oneshot::error::RecvError>) -> Result<Vec<u8>, Failure> {
    end.unwrap_or_else(|_| Err(Failure::here("the command in the chat's VM was stopped")))
}

fn no_answer() -> Failure {
    Failure::here("the command in the chat's VM gave no answer of its own")
}

#[derive(Deserialize)]
struct Looked {
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
struct Saved {
    path: Option<String>,
}

/// Why a command did not run to its end.
enum Given {
    /// Nobody wants it any more.
    Up,
    /// [`SILENCE`].
    Silent,
}

/// Carries one command from its start to its end, `session` being its way to the VM and `vm` this side of it.
async fn run(session: Session, vm: ConsumerIo, image: &str, stdin: Option<Fed>, stdout: Option<DuplexStream>, mut done: oneshot::Sender<Result<Vec<u8>, Failure>>) {
    let ConsumerIo { input, control, mut events, consumed } = vm;
    let (moved, mut session) = (Cell::new(Instant::now()), session);
    let (mut answer, mut stderr) = (Vec::new(), Vec::new());
    let end = {
        let work = async {
            let mut stdout = stdout;
            let taken = async {
                while let Some(event) = events.recv().await {
                    match event {
                        SpawnEvent::Started { .. } => moved.set(Instant::now()),
                        // The VM sends more only for what is marked here, so no more of a file than its window is on this side.
                        SpawnEvent::Stdout { seq, bytes } => {
                            match &mut stdout {
                                // When its reader is gone, the whole command goes.
                                Some(reader) => {
                                    let _ = reader.write_all(&bytes).await;
                                    moved.set(Instant::now());
                                }
                                None => answer.extend(bytes.iter().take(ANSWER_MAX.saturating_sub(answer.len()))),
                            }
                            consumed.stdout_done(seq);
                        }
                        SpawnEvent::Stderr { seq, bytes, .. } => {
                            stderr.extend_from_slice(&bytes);
                            stderr.drain(..stderr.len().saturating_sub(STDERR_MAX));
                            consumed.stderr_done(seq);
                        }
                        SpawnEvent::Note(_) | SpawnEvent::Link(_) | SpawnEvent::Exit(_) | SpawnEvent::Park(_) => {}
                    }
                }
            };
            tokio::join!(&mut session, taken).0
        };
        let fed = async {
            if let Some((mut file, all)) = stdin {
                let mut piece = vec![0; CHUNK_MAX];
                while let Ok(n @ 1..) = file.read(&mut piece).await {
                    let _ = input.send(SpawnInput::Stdin(piece[..n].to_vec())).await;
                    moved.set(Instant::now());
                }
                if all.await.is_err() {
                    return std::future::pending().await;
                }
            }
            let _ = input.send(SpawnInput::StdinEof).await;
            moved.set(Instant::now());
            std::future::pending::<()>().await;
        };
        let silent = async {
            while moved.get().elapsed() < SILENCE {
                tokio::time::sleep_until(moved.get() + SILENCE).await;
            }
        };
        tokio::select! {
            biased;
            end = work => Ok(end),
            () = done.closed() => Err(Given::Up),
            () = silent => Err(Given::Silent),
            () = fed => Err(Given::Up),
        }
    };
    let end = match end {
        Ok(end) => ran(end, answer, &stderr, image),
        Err(given) => {
            // The VM ends the command: a signal, and a stronger one when that did not help.
            let _ = control.send(SpawnInput::Detach { is_final: true });
            if tokio::time::timeout(END_WAIT, &mut session).await.is_err() {
                tracing::info!("a command for the messenger's files is left to the VM's own limits");
            }
            match given {
                Given::Up => return,
                Given::Silent => Err(Failure::here(format!("the chat's VM did not answer: nothing moved for {} seconds", SILENCE.as_secs()))),
            }
        }
    };
    let _ = done.send(end);
}

/// The end of a command that ran, for the agent.
fn ran(end: Result<SpawnOutcome, BridgeError>, answer: Vec<u8>, stderr: &[u8], image: &str) -> Result<Vec<u8>, Failure> {
    let stderr = String::from_utf8_lossy(stderr);
    let said = vm_text(stderr.lines().rfind(|l| !l.trim().is_empty()).unwrap_or_default().trim());
    Err(Failure::here(match end {
        Ok(end) => match end.exit.status() {
            0 => return Ok(answer),
            REFUSED => said,
            status => format!("the command in the chat's VM ended with {status}: {said}"),
        },
        Err(BridgeError::SpawnRefused { code: "not_found", .. }) => format!("the image of the chat's VM (version {}) has no python3, which files need there: the owner has to move the chat to a VM of a newer image", vm_text(image)),
        Err(e) => format!("the chat's VM did not answer: {}", vm_text(&e.to_string())),
    }))
}

/// `why`, with what it is about.
fn about(what: &str, why: Failure) -> Failure {
    Failure { text: format!("{what}: {}", why.text), ..why }
}

impl Place for VmPlace {
    fn look<'a>(&'a self, path: &'a str) -> Step<'a, Found> {
        Box::pin(async move {
            let what = || format!("the file {:?} cannot be sent", vm_text(path));
            let refused = |why: &str| about(&what(), Failure::here(why));
            if path.is_empty() || path.len() > PATH_MAX || path.contains('\0') {
                return Err(refused("that is no path"));
            }
            let answer = self.ask(&["look", path]).await.map_err(|e| about(&what(), e))?;
            let Looked { path, size, sha256 } = serde_json::from_slice(&answer).map_err(|_| about(&what(), no_answer()))?;
            if !path.starts_with('/') || path.len() > PATH_MAX || path.contains('\0') || !(1..=FILE_BYTES_MAX).contains(&size) || !valid_sha256(&sha256) {
                return Err(about(&what(), no_answer()));
            }
            let name = path.rsplit('/').next().unwrap_or_default().to_string();
            if is_env_file(&name) {
                return Err(refused("it is a .env file: such a file holds secrets and is never sent"));
            }
            if !valid_file_name(&name) {
                return Err(refused("its name is too long, or has a character that is not shown: rename it first"));
            }
            Ok(Found { file: FileToUpload { name, size, sha256 }, path, searched: false })
        })
    }

    /// The command begins with the first read: of several files that go out one after the other, none waits in the VM.
    fn open<'a>(&'a self, found: &'a Found) -> Step<'a, Box<dyn AsyncRead + Send + Unpin>> {
        Box::pin(async move {
            let FileToUpload { size, sha256, .. } = &found.file;
            let ((ours, theirs), (begin, begun)) = (tokio::io::duplex(PIPE), oneshot::channel());
            let end = self.command(&["read", &found.path, &size.to_string(), sha256], async { begun.await.is_ok() }, None, Some(theirs))?;
            let reader = FromVm { begin: Some(begin), pipe: ours, end, left: *size, hash: Sha256::new(), sha256: sha256.clone(), over: None };
            Ok(Box::new(reader) as Box<dyn AsyncRead + Send + Unpin>)
        })
    }

    fn there<'a>(&'a self, number: u64, name: &'a str, sha256: &'a str) -> Step<'a, Option<String>> {
        Box::pin(async move {
            let answer = self.ask(&["there", &number.to_string(), name, sha256]).await;
            answer.and_then(|a| self.saved_as(number, name)(&a)).map_err(|e| about(&format!("{name} of message {number}"), e))
        })
    }

    fn create<'a>(&'a self, number: u64, name: &'a str, size: u64, sha256: &'a str) -> Step<'a, Box<dyn Incoming>> {
        Box::pin(async move {
            let ((ours, theirs), (all, whole)) = (tokio::io::duplex(PIPE), oneshot::channel());
            let end = self.command(&["write", &number.to_string(), name, &size.to_string(), sha256], std::future::ready(true), Some((theirs, whole)), None)?;
            let what = format!("{name} of message {number} was not saved");
            Ok(Box::new(ToVm { pipe: ours, all, end, saved_as: Box::new(self.saved_as(number, name)), what, over: None }) as Box<dyn Incoming>)
        })
    }
}

/// A file on its way out of the VM. Its end comes only when the command ended well and all of it was the announced file;
/// otherwise there is an error in its place.
struct FromVm {
    /// Starts the command.
    begin: Option<oneshot::Sender<()>>,
    pipe: DuplexStream,
    end: Done,
    left: u64,
    hash: Sha256,
    sha256: String,
    over: Option<Result<(), Failure>>,
}

impl AsyncRead for FromVm {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let changed = || Failure::here("it changed since it was looked at");
        if self.over.is_none() && buf.remaining() > 0 {
            if let Some(begin) = self.begin.take() {
                let _ = begin.send(());
            }
            let before = buf.filled().len();
            // The pipe itself never fails.
            let _ = ready!(Pin::new(&mut self.pipe).poll_read(cx, buf));
            let came = &buf.filled()[before..];
            if came.is_empty() {
                let end = ended(ready!(Pin::new(&mut self.end).poll(cx)));
                let whole = self.left == 0 && hex::encode(self.hash.finalize_reset()) == self.sha256;
                self.over = Some(end.and_then(|_| if whole { Ok(()) } else { Err(changed()) }));
            } else if let Some(left) = self.left.checked_sub(came.len() as u64) {
                self.left = left;
                self.hash.update(came);
            } else {
                buf.set_filled(before);
                self.over = Some(Err(changed()));
            }
        }
        Poll::Ready(match &self.over {
            Some(Err(e)) => Err(io::Error::other(e.clone())),
            _ => Ok(()),
        })
    }
}

/// A file on its way into the VM.
struct ToVm {
    pipe: DuplexStream,
    /// Says that these were all its bytes. Without it the command never sees their end, so it puts nothing in place.
    all: oneshot::Sender<()>,
    end: Done,
    saved_as: SavedAs,
    what: String,
    /// The command ended before it had all bytes.
    over: Option<Failure>,
}

impl AsyncWrite for ToVm {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.over.is_none() {
            if let Ok(n) = ready!(Pin::new(&mut self.pipe).poll_write(cx, buf)) {
                return Poll::Ready(Ok(n));
            }
            // Nobody reads any more: the command ended.
            self.over = Some(ended(ready!(Pin::new(&mut self.end).poll(cx))).err().unwrap_or_else(no_answer));
        }
        Poll::Ready(Err(io::Error::other(self.over.clone().unwrap_or_else(no_answer))))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

impl Incoming for ToVm {
    fn keep(self: Box<Self>) -> Step<'static, String> {
        let ToVm { pipe, all, end, saved_as, what, over } = *self;
        Box::pin(async move {
            // The end of the bytes, then the word that they are all.
            drop(pipe);
            let _ = all.send(());
            let answer = match over {
                Some(e) => Err(e),
                None => ended(end.await),
            };
            answer.and_then(|a| saved_as(&a)?.ok_or_else(no_answer)).map_err(|e| about(&what, e))
        })
    }
}

#[cfg(test)]
mod tests;
