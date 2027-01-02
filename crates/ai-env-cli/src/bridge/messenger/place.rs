//! Where an agent's files are: this computer ([`super::here`]) or the VM of its chat ([`super::vm_place`]). Both keep the
//! same rules: `send` takes ordinary files of the project and of the download folder, and `get` writes into the download
//! folder alone, under names that nobody chose.
use super::client::Failure;
use ai_env_messenger::wire::{FileInfo, FileToUpload};
use std::future::Future;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};

/// The download folder in the user's home. In it: the agent's name, then the message's number.
pub const FOLDER: &str = ".ai-env-messages";
/// The name of a message's text in its folder, without its ending.
pub const TEXT: &str = "text";

/// The end of a step at a place.
pub type Step<'a, T> = Pin<Box<dyn Future<Output = Result<T, Failure>> + 'a>>;

/// A file that may be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Its name without its folder, its size and its SHA-256.
    pub file: FileToUpload,
    /// Where it really is, all links resolved.
    pub path: String,
    /// Its bytes went through [`super::client::Search`] already. Otherwise they do on their way out.
    pub searched: bool,
}

/// A file on its way into the download folder: nobody sees it before [`Incoming::keep`], and without that nothing stays.
pub trait Incoming: AsyncWrite + Send + Unpin {
    /// All bytes are there: gives the file its name, when its size and SHA-256 are the announced ones. Its path.
    fn keep(self: Box<Self>) -> Step<'static, String>;
}

/// Where the files of one agent are.
pub trait Place {
    /// Judges and measures the file `path` that the agent wants to send; a relative path starts in the project.
    fn look<'a>(&'a self, path: &'a str) -> Step<'a, Found>;

    /// Its bytes. They end with an error when it is another file by now, or when it changed.
    fn open<'a>(&'a self, found: &'a Found) -> Step<'a, Box<dyn AsyncRead + Send + Unpin>>;

    /// The path of the file `name` of message `number`, when it is there with this SHA-256. There with another one: an error.
    fn there<'a>(&'a self, number: u64, name: &'a str, sha256: &'a str) -> Step<'a, Option<String>>;

    /// A new file `name` in the folder of message `number`. `name` comes from [`neutral_name`] or is a text's.
    fn create<'a>(&'a self, number: u64, name: &'a str, size: u64, sha256: &'a str) -> Step<'a, Box<dyn Incoming>>;
}

/// The name under which a received file is kept: `file-1.md`. Some names act by themselves (an agent reads a `CLAUDE.md` as
/// instructions), so nothing stays of the sender's but a short plain ending.
pub fn neutral_name(file: &FileInfo) -> String {
    let ending = file.name.rsplit_once('.').map(|(_, ending)| ending.to_ascii_lowercase());
    match ending.filter(|e| (1..=8).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_alphanumeric())) {
        Some(ending) => format!("file-{}.{ending}", file.index),
        None => format!("file-{}", file.index),
    }
}

/// Whether a file of this name holds a project's secrets: `.env`, `.env.local`. The examples do not.
pub fn is_env_file(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == ".env" || name.strip_prefix(".env.").is_some_and(|kind| !matches!(kind, "example" | "sample" | "template"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_received_file_keeps_nothing_of_its_name_but_a_plain_ending() {
        let name = |name: &str| neutral_name(&FileInfo { index: 3, name: name.into(), size: 1, sha256: String::new() });
        for (given, kept) in [("CLAUDE.md", "file-3.md"), ("a.tar.GZ", "file-3.gz"), (".env", "file-3.env"), ("Makefile", "file-3"), ("a.", "file-3"), ("a.b c", "file-3"), ("a.\u{430}", "file-3"), ("a.toolongone", "file-3")] {
            assert_eq!(name(given), kept, "{given}");
        }
    }

    #[test]
    fn an_env_file_is_known_by_its_name() {
        for (name, is) in [(".env", true), (".ENV", true), (".env.local", true), (".env.example", false), (".env.sample", false), (".env.template", false), (".envrc", false), ("x.env", false), ("env", false)] {
            assert_eq!(is_env_file(name), is, "{name}");
        }
    }
}
