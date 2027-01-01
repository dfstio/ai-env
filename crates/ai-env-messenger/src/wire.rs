//! The requests, the answers and the pushed events.
//!
//! HTTP/1.1 over TLS 1.3 on [`PORT`](crate::limits::PORT), JSON bodies but for a file's bytes, the token in
//! `authorization: Bearer`, checked before any byte of a body is read. Every number is the asking agent's own: the same message has another one for its
//! sender and for each receiver. A request is refused for an unknown field; an answer may hold more than its reader
//! knows, so a newer relay serves an older client.
//!
//! | Request | Body | Answer |
//! |---|---|---|
//! | `POST /v1/present` | [`Present`] | [`Presented`] |
//! | `POST /v1/files` | [`UploadRequest`] | [`Uploads`] |
//! | `PUT /v1/files/U` | the bytes of upload `U` | [`Uploaded`] |
//! | `POST /v1/messages` | [`NewMessage`] | [`Stored`] |
//! | `GET /v1/listen` | | lines of [`Event`] |
//! | `GET /v1/messages?state=waiting`, for the next ones `&after=N` | | [`Waiting`] |
//! | `GET /v1/messages/N` | | [`Delivery`] |
//! | `GET /v1/messages/N/status` | | [`Status`] |
//! | `POST /v1/messages/N/state` | [`Report`] | [`Reported`] |
//! | `GET /v1/messages/N/files/K` | | the bytes, and [`FileInfo`] in [`FILE_HEADER`](crate::limits::FILE_HEADER) |
//! | `POST /v1/call` | [`SourceCall`] | the source's own JSON |
//!
//! A file's bytes have a `content-length` and come without chunks. Their sender announced them first, and gets "busy" there,
//! before one of them moves.
//!
//! The last one is no request of an agent: the owner's panel reads a data source with it, and its token is an agent token
//! (`ai_env_worker::agent_jwt`) of the name [`CALL_NAME`](crate::limits::CALL_NAME), for this one source alone.
//!
//! Any refusal is an [`ErrorBody`] under its [`Code::status`].

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::de::{Deserializer, Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::marker::PhantomData;

use crate::limits::{FILES_MAX, FILE_BYTES_MAX, FILE_NAME_MAX, RECEIVERS_MAX, TEXT_MAX};
use crate::names::valid_name;

/// Reads a list of at most `N`. One more is refused while it is read: in memory 100,000 empty names are twenty times as
/// long as the body that holds them.
fn at_most<'de, D: Deserializer<'de>, T: Deserialize<'de>, const N: usize>(from: D) -> Result<Vec<T>, D::Error> {
    struct List<T, const N: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for List<T, N> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "a list of at most {N}")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut all = Vec::new();
            while let Some(one) = seq.next_element()? {
                if all.len() == N {
                    return Err(A::Error::invalid_length(N + 1, &self));
                }
                all.push(one);
            }
            Ok(all)
        }
    }
    from.deserialize_seq(List::<T, N>(PhantomData))
}

/// What a text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Plain text.
    Text,
    /// Markdown.
    Markdown,
    /// One JSON value; the relay checks that it is one.
    Json,
    /// A kind that a newer relay knows and this program does not: shown as plain text, never sent.
    #[serde(other)]
    Unknown,
}

/// What became of a message at one receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Recorded in S3 and in DynamoDB; not given to the receiver yet.
    Stored,
    /// The receiver's program gave it to the agent.
    Handed,
    /// The agent's side is at a question that only its owner can answer.
    WaitingOwner,
    /// The agent's side reports the end of its work on it.
    Confirmed,
    /// The work ended by an error or by Stop.
    Failed,
    /// Nobody took it in 7 days, or its receiver began anew.
    Expired,
    /// A state that a newer relay knows and this program does not.
    #[serde(other)]
    Unknown,
}

impl State {
    /// Whether nothing follows it.
    pub const fn is_final(self) -> bool {
        matches!(self, State::Confirmed | State::Failed | State::Expired)
    }

    /// Whether a receiver may report `next` after `self`. What it reported before it may report again, as after an answer
    /// that was lost: that changes nothing. `Stored` and `Expired` are the relay's own, and nobody reports `Unknown`.
    pub const fn may_become(self, next: State) -> bool {
        matches!(
            (self, next),
            (State::Stored | State::Handed | State::WaitingOwner, State::Handed | State::Confirmed | State::Failed)
                | (State::Handed | State::WaitingOwner, State::WaitingOwner)
                | (State::Confirmed, State::Confirmed)
                | (State::Failed, State::Failed)
        )
    }
}

/// `POST /v1/call`: one call of an op that only reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCall {
    /// The source's name.
    pub source: String,
    /// The op's name.
    pub op: String,
    /// Its parameters.
    #[serde(default)]
    pub params: serde_json::Map<String, serde_json::Value>,
}

/// `POST /v1/present`: shows a new token, which makes the older ones of its name end at once.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Present {
    /// The name starts anew: nothing that was sent to it before is given to this holder. A uuid that the holder's program
    /// chose for this one start. A repeat carries the same one and changes nothing more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh: Option<String>,
}

impl Present {
    /// Its form, which both sides check.
    pub fn check(&self) -> Result<(), Code> {
        self.fresh.as_deref().is_none_or(ai_env_worker::globs::valid_uuid).then_some(()).ok_or(Code::BadRequest)
    }
}

/// The answer to [`Present`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presented {
    /// The token's name.
    pub name: String,
    /// The relay's clock, unix seconds.
    pub now: u64,
    /// When the token ends, unix seconds.
    pub exp: u64,
    /// Messages that wait for this name.
    pub waiting: u32,
}

/// `POST /v1/files`: announces a file, before its bytes and before the message that names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadRequest {
    /// Exactly one: with it a place for its bytes is kept, and an agent has one.
    #[serde(deserialize_with = "at_most::<_, _, 1>")]
    pub files: Vec<FileToUpload>,
}

/// A file as its owner measured it. The upload takes these bytes and no others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileToUpload {
    /// The name it is shown with; never a path.
    pub name: String,
    /// Bytes, 1 to [`FILE_BYTES_MAX`].
    pub size: u64,
    /// SHA-256, 64 lower-case hex digits.
    pub sha256: String,
}

/// The answer to [`UploadRequest`], in its order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uploads {
    /// One for each file.
    pub uploads: Vec<Upload>,
}

/// One announced upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    /// The upload's id: `PUT /v1/files/U` takes its bytes, and [`NewMessage::files`] names it.
    pub upload: String,
    /// Until when its bytes can come, unix seconds.
    pub expires_at: u64,
}

/// The answer to `PUT /v1/files/U`: the file is there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uploaded {
    /// The upload's id.
    pub upload: String,
}

/// `POST /v1/messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewMessage {
    /// A version 7 uuid that the sender's program chose. A retry carries the same one and gets the first answer again.
    pub id: String,
    /// The receivers, 1 to [`RECEIVERS_MAX`], each once, each in the token's list.
    #[serde(deserialize_with = "at_most::<_, _, RECEIVERS_MAX>")]
    pub to: Vec<String>,
    /// What the text is.
    pub kind: Kind,
    /// The text, at most [`TEXT_MAX`] bytes. Empty only beside a file.
    pub text: String,
    /// The number of an earlier message between the same two agents; only with one receiver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<u64>,
    /// Ids of finished uploads, at most [`FILES_MAX`].
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "at_most::<_, _, FILES_MAX>")]
    pub files: Vec<String>,
}

/// The answer to [`NewMessage`]: S3 and DynamoDB both hold the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored {
    /// Its number for the sender.
    pub number: u64,
    /// Unix seconds.
    pub stored_at: u64,
    /// Unix seconds: who has not taken it by then never gets it.
    pub expires_at: u64,
}

/// A file of a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    /// Its place in the message, from 1.
    pub index: u32,
    /// The name its sender gave it: shown, never used as a path.
    pub name: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256, 64 lower-case hex digits.
    pub sha256: String,
}

impl FileInfo {
    /// As [`FILE_HEADER`](crate::limits::FILE_HEADER) holds it: JSON in base64, because a name can be of any script.
    pub fn to_header(&self) -> String {
        STANDARD.encode(serde_json::to_vec(self).unwrap_or_default())
    }

    /// The file that such a header describes. Its form is not checked.
    pub fn from_header(header: &str) -> Option<FileInfo> {
        serde_json::from_slice(&STANDARD.decode(header).ok()?).ok()
    }
}

/// A message as its receiver gets it. Its sender can ask for it too, by its own number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// Its number for the asking agent.
    pub number: u64,
    /// Who wrote it.
    pub from: String,
    /// Its receivers, for its sender alone: a receiver does not learn who else got it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<String>,
    /// What the text is.
    pub kind: Kind,
    /// The text.
    pub text: String,
    /// The asking agent's number of the message it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<u64>,
    /// Its files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileInfo>,
    /// Unix seconds.
    pub stored_at: u64,
    /// Where it stands at the asking receiver. Its sender gets none here: [`Status`] has one for each receiver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    /// It was handed over before and no end was reported: the work may have begun already.
    #[serde(default)]
    pub again: bool,
}

/// `GET /v1/messages?state=waiting`: what is not at its end, the oldest first, without the texts; with `&after=N` only what
/// has a higher number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiting {
    /// At most 50.
    pub messages: Vec<Head>,
    /// There are more: they come after the last one's number.
    pub more: bool,
}

/// A message without its text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    /// The asking agent's number.
    pub number: u64,
    /// Who wrote it.
    pub from: String,
    /// What the text is.
    pub kind: Kind,
    /// The text's bytes.
    pub size: u64,
    /// How many files it has.
    pub files: u32,
    /// Unix seconds.
    pub stored_at: u64,
    /// Where it stands.
    pub state: State,
}

/// `POST /v1/messages/N/state`: the receiver's side says what became of the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// The new state: `handed`, `waiting_owner`, `confirmed` or `failed` ([`State::may_become`]).
    pub state: State,
}

/// The answer to [`Report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reported {
    /// The state now.
    pub state: State,
}

/// `GET /v1/messages/N/status`, for the sender alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The sender's number.
    pub number: u64,
    /// Unix seconds.
    pub stored_at: u64,
    /// One for each receiver, in the order of [`NewMessage::to`].
    pub receivers: Vec<ReceiverState>,
}

/// One receiver of a sent message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiverState {
    /// The receiver.
    pub name: String,
    /// Where the message stands there.
    pub state: State,
    /// Since when, unix seconds.
    pub since: u64,
}

/// One line of `GET /v1/listen`: JSON, then `\n`. The first is `hello`; then the messages that are handed over but not
/// at their end, then the waiting ones, both in the order of their numbers, then each new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum Event {
    /// The connection stands.
    Hello {
        /// The token's name.
        name: String,
        /// Its list.
        to: Vec<String>,
        /// The relay's clock, unix seconds.
        now: u64,
        /// When the token ends, unix seconds.
        exp: u64,
    },
    /// A message.
    Message(Delivery),
    /// A message was pushed before and is taken back: its sender's name was revoked, or it expired.
    Withdrawn {
        /// The receiver's number.
        number: u64,
    },
    /// Too many messages: the direction from one name to another rests until then. Both get this.
    Paused {
        /// The sender.
        from: String,
        /// The receiver.
        to: String,
        /// Unix seconds.
        until: u64,
    },
    /// A sign of life.
    Tick,
    /// The last line: why the relay ends the connection.
    Bye {
        /// The reason: [`Code::Elsewhere`], [`Code::Off`], or a token's end.
        code: Code,
    },
    /// An event that a newer relay knows and this program does not.
    #[serde(other)]
    Unknown,
}

/// A refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// What it is.
    pub error: ErrorInfo,
}

/// What a refusal says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorInfo {
    /// The reason.
    pub code: Code,
    /// For a person: never a text, a token, a link or a name outside the asking token's list.
    pub text: String,
    /// The name of the asking token's list that it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Unix seconds: when to try again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
}

/// Why a request was refused, or a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// No token, or one whose signature is nobody's: one answer for every such case.
    TokenRefused,
    /// The token passed its end.
    TokenEnded,
    /// A newer token of this name was shown.
    TokenReplaced,
    /// The owner revoked the name or the token.
    TokenRevoked,
    /// A name is outside the token's list, whether or not anybody has it.
    NotAllowed,
    /// The asking agent has no message or file of this number.
    NoSuchMessage,
    /// The request is not of its form.
    BadRequest,
    /// The text, the body or a file is too large, or there are too many.
    TooLarge,
    /// The text says it is JSON and is not.
    BadJson,
    /// A recognised secret in the text or in a text file.
    SecretFound,
    /// The same id came before with another content.
    IdReused,
    /// An upload is missing, or is not what was announced.
    FileMissing,
    /// The files could not be checked and copied in time.
    FileUnchecked,
    /// The state cannot follow the present one.
    BadState,
    /// Too many messages in this direction: it rests until `until`.
    Paused,
    /// Too many messages of this sender wait for the receiver.
    InboxFull,
    /// The day's bytes for files are used up.
    FilesUsedUp,
    /// Too many requests, or too many at once.
    Busy,
    /// Another program listens for this name now.
    Elsewhere,
    /// The owner switched the messenger off, or it rests after a fault.
    Off,
    /// S3 or DynamoDB did not take it, or did not say whether they did. The same request again, with the same id, settles it.
    StoreFault,
    /// The data source is not connected, or it answered with an error, or not in time.
    SourceFault,
    /// A code that a newer relay knows and this program does not.
    #[serde(other)]
    Unknown,
}

impl Code {
    /// The HTTP status it goes out under.
    pub const fn status(self) -> u16 {
        match self {
            Code::TokenRefused | Code::TokenEnded | Code::TokenReplaced | Code::TokenRevoked => 401,
            Code::NotAllowed => 403,
            Code::NoSuchMessage => 404,
            Code::IdReused | Code::BadState | Code::Elsewhere => 409,
            Code::TooLarge => 413,
            Code::BadRequest | Code::BadJson | Code::SecretFound | Code::FileMissing | Code::FileUnchecked | Code::Unknown => 422,
            Code::Paused | Code::InboxFull | Code::FilesUsedUp | Code::Busy => 429,
            Code::SourceFault => 502,
            Code::Off | Code::StoreFault => 503,
        }
    }

    /// Whether the same request can succeed a little later without anybody's doing.
    pub const fn passes(self) -> bool {
        matches!(self, Code::Busy | Code::StoreFault | Code::FileUnchecked)
    }
}

/// Whether `s` is a SHA-256 in lower-case hex.
pub fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `s` can be shown as a file's name: no path, no control character, nothing that breaks the line, turns the text
/// around or is not seen. The two joiners stay, which Persian words and some emoji need.
pub fn valid_file_name(s: &str) -> bool {
    let hidden = |c: char| {
        matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    };
    !s.is_empty() && s.len() <= FILE_NAME_MAX && s != "." && s != ".." && !s.chars().any(|c| c.is_control() || c == '/' || c == '\\' || hidden(c))
}

impl UploadRequest {
    /// Its file, if it is of its form, which both sides check.
    pub fn check(&self) -> Result<&FileToUpload, Code> {
        let [file] = self.files.as_slice() else { return Err(Code::BadRequest) };
        if file.size > FILE_BYTES_MAX {
            return Err(Code::TooLarge);
        }
        let good = file.size > 0 && valid_file_name(&file.name) && valid_sha256(&file.sha256);
        good.then_some(file).ok_or(Code::BadRequest)
    }
}

impl NewMessage {
    /// Its form, which both sides check: everything but the token's list, the limits and the secrets.
    pub fn check(&self) -> Result<(), Code> {
        use ai_env_worker::globs::{valid_uuid, valid_uuid7};
        if self.text.len() > TEXT_MAX || self.files.len() > FILES_MAX || self.to.len() > RECEIVERS_MAX {
            return Err(Code::TooLarge);
        }
        let twice = |all: &[String]| all.iter().enumerate().any(|(i, a)| all[..i].contains(a));
        let named = !self.to.is_empty() && self.to.iter().all(|n| valid_name(n)) && !twice(&self.to);
        let files = self.files.iter().all(|f| valid_uuid(f)) && !twice(&self.files);
        let says = !self.text.is_empty() || !self.files.is_empty();
        let reply = self.reply_to.is_none_or(|n| n > 0 && self.to.len() == 1);
        if !valid_uuid7(&self.id) || !named || !files || !says || !reply || self.kind == Kind::Unknown {
            return Err(Code::BadRequest);
        }
        if self.kind == Kind::Json && serde_json::from_str::<serde::de::IgnoredAny>(&self.text).is_err() {
            return Err(Code::BadJson);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0199a1b2-0000-7000-8000-000000000001";

    fn message() -> NewMessage {
        NewMessage { id: ID.into(), to: vec!["lead".into()], kind: Kind::Text, text: "hello".into(), reply_to: None, files: vec![] }
    }

    fn with(change: impl FnOnce(&mut NewMessage)) -> Result<(), Code> {
        let mut m = message();
        change(&mut m);
        m.check()
    }

    #[test]
    fn a_message_has_one_form() {
        assert_eq!(message().check(), Ok(()));
        assert_eq!(with(|m| m.reply_to = Some(3)), Ok(()));
        assert_eq!(with(|m| m.text = "x".repeat(TEXT_MAX)), Ok(()));
        assert_eq!(with(|m| m.text = "x".repeat(TEXT_MAX + 1)), Err(Code::TooLarge));
        assert_eq!(with(|m| m.to = (0..RECEIVERS_MAX).map(|i| format!("vm-{i}")).collect()), Ok(()));
        assert_eq!(with(|m| m.to = (0..=RECEIVERS_MAX).map(|i| format!("vm-{i}")).collect()), Err(Code::TooLarge));
        assert_eq!(with(|m| { m.text.clear(); m.files = vec![ID.into()] }), Ok(()), "a file alone");
        type Change = fn(&mut NewMessage);
        let bad: [(&str, Change); 10] = [
            ("no receiver", |m| m.to.clear()),
            ("a receiver twice", |m| m.to = vec!["lead".into(), "lead".into()]),
            ("no name", |m| m.to = vec!["Lead".into()]),
            ("an empty text", |m| m.text.clear()),
            ("no uuid 7", |m| m.id = "0199a1b2-0000-4000-8000-000000000001".into()),
            ("reply to 0", |m| m.reply_to = Some(0)),
            ("a reply to two", |m| { m.reply_to = Some(1); m.to = vec!["lead".into(), "vm-1".into()] }),
            ("a path for an upload", |m| m.files = vec!["../x".into()]),
            ("an upload twice", |m| m.files = vec![ID.into(), ID.into()]),
            ("no kind of ours", |m| m.kind = Kind::Unknown),
        ];
        for (what, change) in bad {
            assert_eq!(with(change), Err(Code::BadRequest), "{what}");
        }
    }

    #[test]
    fn json_is_one_value() {
        let json = |text: &str| with(|m| { m.kind = Kind::Json; m.text = text.into() });
        assert_eq!(json(r#"{"a":[1,null]}"#), Ok(()));
        for bad in ["{", "{} {}", "nil", r#"{"a":1,}"#] {
            assert_eq!(json(bad), Err(Code::BadJson), "{bad}");
        }
        assert_eq!(json(&"[".repeat(TEXT_MAX)), Err(Code::BadJson), "depth is bounded, not the stack");
    }

    #[test]
    fn files_are_measured_and_named_without_a_path() {
        let of = |name: &str, size| FileToUpload { name: name.into(), size, sha256: "0a".repeat(32) };
        let file = |name: &str, size| UploadRequest { files: vec![of(name, size)] }.check().map(|_| ());
        assert_eq!(file("report.md", 1), Ok(()));
        assert_eq!(file("отчёт 1.pdf", FILE_BYTES_MAX), Ok(()));
        assert_eq!(file("a", FILE_BYTES_MAX + 1), Err(Code::TooLarge));
        for bad in ["", ".", "..", "a/b", "a\\b", "a\nb", &"x".repeat(FILE_NAME_MAX + 1)] {
            assert_eq!(file(bad, 1), Err(Code::BadRequest), "{bad:?}");
        }
        // The text's direction, breaks of the line, and what nobody sees.
        for hidden in ['\u{202e}', '\u{2066}', '\u{61c}', '\u{2028}', '\u{2029}', '\u{ad}', '\u{180e}', '\u{200b}', '\u{2060}', '\u{feff}', '\u{e0041}'] {
            assert_eq!(file(&format!("a{hidden}b"), 1), Err(Code::BadRequest), "{hidden:?}");
        }
        assert_eq!(file("\u{1f469}\u{200d}\u{1f4bb}.png", 1), Ok(()), "an emoji of two");
        assert_eq!(file("a", 0), Err(Code::BadRequest), "an empty file");
        assert_eq!(UploadRequest { files: vec![] }.check(), Err(Code::BadRequest));
        assert_eq!(UploadRequest { files: vec![of("a", 1), of("b", 1)] }.check(), Err(Code::BadRequest), "one at a time");
        assert_eq!(UploadRequest { files: vec![of("a", 1)] }.check(), Ok(&of("a", 1)));
        for bad in ["", "0A", &"0A".repeat(32), &"0g".repeat(32)] {
            assert!(!valid_sha256(bad), "{bad}");
        }
    }

    #[test]
    fn requests_are_strict_and_answers_are_not() {
        let start = Present { fresh: Some(ID.into()) };
        assert_eq!(serde_json::from_value::<Present>(serde_json::json!({ "fresh": ID })).unwrap(), start);
        assert!(serde_json::from_str::<Present>("{}").is_ok_and(|p| p == Present::default()));
        assert_eq!((start.check(), Present::default().check()), (Ok(()), Ok(())));
        assert_eq!(Present { fresh: Some("yes".into()) }.check(), Err(Code::BadRequest), "a start without an id cannot be repeated");
        assert!(serde_json::from_str::<Present>(r#"{"fresh":true}"#).is_err());
        assert!(serde_json::from_str::<Present>(r#"{"later":1}"#).is_err());
        assert!(serde_json::from_str::<Report>(r#"{"state":"handed","x":1}"#).is_err());
        assert!(serde_json::from_str::<Stored>(r#"{"number":1,"stored_at":2,"expires_at":3,"later":4}"#).is_ok());
        assert_eq!(serde_json::from_str::<Event>(r#"{"ev":"later","x":1}"#).ok(), Some(Event::Unknown));
        assert_eq!(serde_json::from_str::<ErrorBody>(r#"{"error":{"code":"later","text":"t"}}"#).map(|e| e.error.code).ok(), Some(Code::Unknown));
        // A message of a kind and in a state that came later is a message still.
        let later = r#"{"ev":"message","number":1,"from":"lead","kind":"later","text":"t","stored_at":2,"state":"later"}"#;
        let Ok(Event::Message(d)) = serde_json::from_str::<Event>(later) else { panic!("not read") };
        assert_eq!((d.kind, d.state, d.again), (Kind::Unknown, Some(State::Unknown), false));
        assert_eq!(serde_json::to_string(&Event::Tick).ok().as_deref(), Some(r#"{"ev":"tick"}"#));
        assert_eq!(serde_json::to_string(&Event::Bye { code: Code::Off }).ok().as_deref(), Some(r#"{"ev":"bye","code":"off"}"#));
    }

    /// An empty name takes three bytes of a body and 24 in memory.
    #[test]
    fn a_list_is_refused_before_it_is_read_to_its_end() {
        let body = |to: usize, files: usize| serde_json::json!({ "id": ID, "to": vec![""; to], "kind": "text", "text": "", "files": vec![""; files] }).to_string();
        let read = |body: &str| serde_json::from_str::<NewMessage>(body).map(|m| (m.to.len(), m.files.len())).map_err(|e| e.to_string());
        assert_eq!(read(&body(RECEIVERS_MAX, FILES_MAX)), Ok((RECEIVERS_MAX, FILES_MAX)));
        assert!(read(&body(RECEIVERS_MAX + 1, 0)).is_err_and(|e| e.contains("a list of at most 20")));
        assert!(read(&body(1, FILES_MAX + 1)).is_err_and(|e| e.contains("a list of at most 10")));
        // What stands behind the first one too many is not looked at.
        let long = body(100_000, 0);
        let far = long.find("\"to\"").map(|at| at + 3 * RECEIVERS_MAX + 20).expect("the list");
        let error = serde_json::from_str::<NewMessage>(&long).expect_err("too many");
        assert!(error.column() < far, "read to {} of {}", error.column(), long.len());
        let file = serde_json::json!({ "name": "a", "size": 1, "sha256": "0a".repeat(32) });
        assert!(serde_json::from_value::<UploadRequest>(serde_json::json!({ "files": [file] })).is_ok());
        assert!(serde_json::from_value::<UploadRequest>(serde_json::json!({ "files": [file, file] })).is_err());
    }

    fn delivery() -> Delivery {
        Delivery { number: 17, from: "lead".into(), to: vec![], kind: Kind::Text, text: "hello".into(), reply_to: None, files: vec![], stored_at: 1, state: Some(State::Stored), again: false }
    }

    /// Each side is told what is its own to know.
    #[test]
    fn a_receiver_gets_a_state_and_the_sender_its_receivers() {
        let received = serde_json::to_value(delivery()).expect("json");
        assert_eq!((received.get("to"), received["state"].as_str()), (None, Some("stored")));
        let own = Delivery { to: vec!["vm-1".into(), "vm-2".into()], state: None, ..delivery() };
        let sent = serde_json::to_value(&own).expect("json");
        assert_eq!((sent["to"].as_array().map(Vec::len), sent.get("state")), (Some(2), None));
        assert_eq!(serde_json::from_value::<Delivery>(sent).ok(), Some(own));
    }

    #[test]
    fn a_pushed_message_is_one_line_whatever_its_text() {
        let text = "a\nb\r\n\u{2028}{\"ev\":\"bye\",\"code\":\"off\"}";
        let d = Delivery { text: text.into(), ..delivery() };
        let line = serde_json::to_string(&Event::Message(d.clone())).expect("json");
        assert!(!line.contains('\n') && !line.contains('\r'));
        assert_eq!(serde_json::from_str::<Event>(&line).ok(), Some(Event::Message(d)));
    }

    /// A header holds ASCII alone, and a file's name can be of any script.
    #[test]
    fn a_file_is_described_in_a_header() {
        for name in ["report.md", "отчёт 1.pdf", "\u{1f469}\u{200d}\u{1f4bb}.png", "a\"b, c=d"] {
            let file = FileInfo { index: 2, name: name.into(), size: 7, sha256: "0a".repeat(32) };
            let header = file.to_header();
            assert!(header.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)), "{header}");
            assert_eq!(FileInfo::from_header(&header), Some(file));
        }
        for bad in ["", "e30=", "e30", "{}", "\u{e4}"] {
            assert_eq!(FileInfo::from_header(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_message_ends_once() {
        use State::*;
        let all = [Stored, Handed, WaitingOwner, Confirmed, Failed, Expired, Unknown];
        let reported = [Handed, WaitingOwner, Confirmed, Failed];
        for from in all {
            for to in all {
                let may = from.may_become(to);
                assert!(!may || reported.contains(&to), "{to:?} is nobody's to report");
                assert!(!may || !from.is_final() || from == to, "{from:?} to {to:?}");
            }
            // The answer to a report can be lost, and a message is handed over once more after a broken connection.
            assert_eq!(from.may_become(from), reported.contains(&from), "{from:?} again");
        }
        assert!(Stored.may_become(Handed) && Handed.may_become(Confirmed) && WaitingOwner.may_become(Handed));
        assert!(!Stored.may_become(WaitingOwner), "nobody has it yet");
    }
}
