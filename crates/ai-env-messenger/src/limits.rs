//! The numbers both sides know. Sizes are bytes, times seconds.

/// The version of this protocol, in the header [`VERSION_HEADER`] of every request and answer.
pub const VERSION: u32 = 1;
/// Its header.
pub const VERSION_HEADER: &str = "ai-env-msg";
/// The header of a file's answer that says what the file is ([`crate::wire::FileInfo::to_header`]).
pub const FILE_HEADER: &str = "ai-env-msg-file";
/// The messenger's port on the relay.
pub const PORT: u16 = 8443;

/// A token's lifetime: 7 days, the only one there is.
pub const TOKEN_TTL_S: u64 = 604_800;
/// The most names in a token's `to`.
pub const TO_MAX: usize = 64;
/// Messages an hour from one agent to another, when the owner's file names no other number.
pub const PER_HOUR_DEFAULT: u32 = 60;
/// The highest number the owner's file can name.
pub const PER_HOUR_MAX: u32 = 3_600;
/// How long a direction is paused after too many messages.
pub const PAUSE_S: u64 = 3_600;

/// The longest text of a message.
pub const TEXT_MAX: usize = 131_072;
/// The longest body of a request: the longest text with ordinary JSON escapes, and the fields around it.
pub const BODY_MAX: usize = 393_216;
/// The most receivers of one message.
pub const RECEIVERS_MAX: usize = 20;
/// The most files of one message.
pub const FILES_MAX: usize = 10;
/// The largest file of a message.
pub const FILE_BYTES_MAX: u64 = 100_000_000;
/// The largest transfer, whatever it is for: a file of a message is smaller.
pub const TRANSFER_BYTES_MAX: u64 = 1_000_000_000;
/// The largest piece of a transfer.
pub const PIECE: usize = 65_536;
/// The longest name of a file; it is only shown.
pub const FILE_NAME_MAX: usize = 200;
/// Bytes of files that one agent may upload in a day (UTC).
pub const FILE_BYTES_PER_DAY: u64 = 1_000_000_000;
/// A file counts as at least this many of them: each costs calls and entries, however small it is.
pub const FILE_DAY_MIN: u64 = 100_000;
/// Messages of one sender that may wait for one receiver.
pub const WAITING_MAX: u32 = 50;

/// The relay's time for one message: it copies its files and records it.
pub const SEND_S: u64 = 120;
/// How long a message waits for its receiver.
pub const WAIT_S: u64 = 604_800;
/// How long a message and its files can be fetched, and when their deletion starts.
pub const KEEP_S: u64 = 2_592_000;
/// How long the bytes of an announced upload can come.
pub const UPLOAD_S: u64 = 3_600;
/// A transfer of which nothing moves for this long is cut.
pub const TRANSFER_STILL_S: u64 = 30;
/// How long an agent waits for a transfer's place before it gives up.
pub const TRANSFER_WAIT_S: u64 = 600;
/// A listening connection gets a sign of life this often.
pub const TICK_S: u64 = 20;
/// Without one for this long, the listener connects again.
pub const TICK_DEAD_S: u64 = 60;
/// The longest body of a [`SourceCall`](crate::wire::SourceCall).
pub const CALL_BODY_MAX: usize = 8_192;
/// The longest answer to one.
pub const CALL_ANSWER_MAX: usize = 262_144;
/// The source's time for one.
pub const CALL_S: u64 = 10;
/// The `sub` of the agent token that may make one: `ai-env relay token mint SCOPE --agent panel`, where the scope names one
/// source in full. Every other name's token opens a source only with a chat's session token beside it.
pub const CALL_NAME: &str = "panel";
/// How far two clocks may differ.
pub const CLOCK_SKEW_S: u64 = 60;

/// How long a transfer of `size` bytes may take in all: 100 KB a second, and two minutes.
pub const fn transfer_s(size: u64) -> u64 {
    120 + size / 100_000
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The approved numbers as numbers. Every other test takes them by their names and would go along with a wrong one.
    #[test]
    fn the_approved_numbers() {
        assert_eq!((VERSION, VERSION_HEADER, PORT), (1, "ai-env-msg", 8443));
        assert_eq!((TRANSFER_BYTES_MAX, PIECE, FILE_HEADER), (1_000_000_000, 64 * 1_024, "ai-env-msg-file"));
        assert_eq!((UPLOAD_S, TRANSFER_STILL_S, TRANSFER_WAIT_S), (3_600, 30, 600));
        assert_eq!((CALL_BODY_MAX, CALL_ANSWER_MAX, CALL_S, CALL_NAME), (8 * 1_024, 256 * 1_024, 10, "panel"));
        assert_eq!([0, 99_999, 100_000, FILE_BYTES_MAX, TRANSFER_BYTES_MAX].map(transfer_s), [120, 120, 121, 1_120, 10_120]);
        assert_eq!((TOKEN_TTL_S, WAIT_S, KEEP_S), (7 * 86_400, 7 * 86_400, 30 * 86_400));
        assert_eq!((PER_HOUR_DEFAULT, PER_HOUR_MAX, PAUSE_S, WAITING_MAX), (60, 3_600, 3_600, 50));
        assert_eq!((TO_MAX, RECEIVERS_MAX, FILES_MAX, FILE_NAME_MAX), (64, 20, 10, 200));
        assert_eq!((TEXT_MAX, BODY_MAX), (128 * 1_024, 384 * 1_024));
        assert_eq!((FILE_BYTES_MAX, FILE_BYTES_PER_DAY, FILE_DAY_MIN), (100_000_000, 1_000_000_000, 100_000));
        assert_eq!((SEND_S, TICK_S, TICK_DEAD_S, CLOCK_SKEW_S), (120, 20, 60, 60));
    }
}
