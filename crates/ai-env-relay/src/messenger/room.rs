//! The messenger's share of memory for texts. Whoever holds a body, an answer, a line or a buffer for S3 or the table has
//! a place for it here first, so the sum is a number that `config.rs`'s budget counts, whatever the agents do.
//!
//! There are two rooms: one for requests, one for the lines of listeners, so readers that take nothing cannot stop a send.
//! Of the one for requests each name has a part, so that an agent that sends or reads slowly leaves room for the others.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Places are given out in pieces of this many bytes.
const PIECE: usize = 1_024;

/// A room, or a part of one.
#[derive(Debug, Clone)]
pub struct Room {
    free: Arc<Semaphore>,
    pieces: usize,
    /// The room that this is a part of.
    whole: Option<Arc<Semaphore>>,
}

/// A place in a room, until it is dropped.
#[derive(Debug)]
pub struct Place {
    place: OwnedSemaphorePermit,
    /// The same place in the whole room.
    whole: Option<OwnedSemaphorePermit>,
}

/// Bytes with the place that they take.
#[derive(Debug)]
pub struct Held {
    /// The bytes.
    pub bytes: Bytes,
    /// Their place; none for what is as small as a head.
    pub place: Option<Place>,
}

fn pieces(bytes: usize) -> usize {
    bytes.div_ceil(PIECE)
}

impl Room {
    /// A room of `bytes`.
    pub fn new(bytes: usize) -> Room {
        Room { free: Arc::new(Semaphore::new(bytes / PIECE)), pieces: bytes / PIECE, whole: None }
    }

    /// A part of this room, for whoever may never hold more than `bytes` of it. Nothing is set aside: a place in the part
    /// is one in the whole room too.
    pub fn part(&self, bytes: usize) -> Room {
        Room { whole: Some(Arc::clone(&self.free)), ..Room::new(bytes) }
    }

    /// A place for `bytes`, in the order of asking, waiting at most `within`. None if there was none by then, or if the
    /// whole room is too small.
    pub async fn take(&self, bytes: usize, within: Duration) -> Option<Place> {
        let n = pieces(bytes);
        if n > self.pieces {
            return None;
        }
        let n = u32::try_from(n).ok()?;
        let asked = async {
            // Its own part first: who waits for that keeps nobody else waiting.
            let place = Arc::clone(&self.free).acquire_many_owned(n).await.ok()?;
            let whole = match &self.whole {
                Some(whole) => Some(Arc::clone(whole).acquire_many_owned(n).await.ok()?),
                None => None,
            };
            Some(Place { place, whole })
        };
        tokio::time::timeout(within, asked).await.ok()?
    }

    /// Bytes that nobody holds.
    pub fn free(&self) -> usize {
        self.free.available_permits() * PIECE
    }
}

impl Place {
    /// Gives back all but `bytes`: a text needs more while it is made than while it waits.
    pub fn shrink(&mut self, bytes: usize) {
        let over = self.place.num_permits().saturating_sub(pieces(bytes));
        drop(self.place.split(over));
        drop(self.whole.as_mut().map(|whole| whole.split(over)));
    }
}

impl From<Vec<u8>> for Held {
    fn from(bytes: Vec<u8>) -> Held {
        Held { bytes: bytes.into(), place: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_room_gives_out_no_more_than_it_has() {
        let room = Room::new(10 * PIECE);
        let short = Duration::from_secs(1);
        assert!(room.take(10 * PIECE + 1, short).await.is_none(), "more than the whole room: at once, not after the wait");
        let mut first = room.take(9 * PIECE + 1, short).await.expect("all of it");
        assert_eq!(room.free(), 0);
        assert!(room.take(1, short).await.is_none());
        first.shrink(PIECE);
        assert_eq!(room.free(), 9 * PIECE);
        first.shrink(5 * PIECE);
        assert_eq!(room.free(), 9 * PIECE, "it never grows");
        let second = room.take(9 * PIECE, short).await.expect("the rest");
        drop(first);
        drop(second);
        assert_eq!(room.free(), 10 * PIECE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_part_takes_no_more_than_its_share_and_counts_in_the_whole_room() {
        let room = Room::new(10 * PIECE);
        let (one, other) = (room.part(6 * PIECE), room.part(6 * PIECE));
        let short = Duration::from_secs(1);
        assert!(one.take(7 * PIECE, short).await.is_none());
        let mut held = one.take(5 * PIECE, short).await.expect("its part");
        assert_eq!((one.free(), other.free(), room.free()), (PIECE, 6 * PIECE, 5 * PIECE));
        assert!(one.take(2 * PIECE, short).await.is_none(), "its part is used up, the room is not");
        assert!(other.take(6 * PIECE, short).await.is_none(), "the room is used up, its part is not");
        assert_eq!((one.free(), other.free(), room.free()), (PIECE, 6 * PIECE, 5 * PIECE), "who got no place holds nothing");
        held.shrink(PIECE);
        assert_eq!((one.free(), room.free()), (5 * PIECE, 9 * PIECE));
        // Whoever waits for its own part is in nobody's way.
        let full = one.take(5 * PIECE, short).await.expect("the rest of its part");
        let waits = one.take(PIECE, short);
        tokio::pin!(waits);
        assert!(tokio::time::timeout(Duration::ZERO, waits.as_mut()).await.is_err());
        assert!(other.take(4 * PIECE, Duration::ZERO).await.is_some());
        drop((held, full));
        assert!(waits.await.is_some());
        assert_eq!((one.free(), room.free()), (6 * PIECE, 10 * PIECE));
    }
}
