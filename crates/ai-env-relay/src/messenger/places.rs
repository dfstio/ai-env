//! The places of the transfers: a few at the same time, whatever moves and whichever way, and one of each name. Who finds
//! none hears it before any byte moves.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::face::House;
use super::record;

/// Transfers at the same time, both ways, of all names.
pub const TRANSFERS: usize = 4;
/// An upload that was announced has its place kept for this long.
const KEPT: Duration = Duration::from_secs(10);
/// Who finds no place is told to come again after this long.
const AGAIN_S: u64 = 5;

/// The places. A copy shares them.
#[derive(Clone)]
pub struct Places {
    taken: Arc<Mutex<Taken>>,
    house: Arc<dyn House>,
}

#[derive(Default)]
struct Taken {
    /// The last number.
    last: u64,
    places: Vec<Taking>,
}

struct Taking {
    number: u64,
    name: String,
    /// It is kept for an upload until then. None: its transfer is under way.
    until: Option<Instant>,
}

/// A place, until it is dropped.
pub struct Place {
    places: Places,
    number: u64,
}

impl Places {
    /// All of them, free. `house` has the clock.
    pub fn new(house: Arc<dyn House>) -> Places {
        Places { taken: Arc::default(), house }
    }

    /// A place for a transfer of `name`, which has one at a time, or when to ask again, unix seconds. One that is kept for
    /// the name's upload is not given: see [`Places::take_kept`].
    pub fn take(&self, name: &str) -> Result<Place, u64> {
        self.free(name, false).ok_or_else(|| self.again())
    }

    /// The same for an upload that is announced now, or was: it gets the place that [`Place::keep`] kept for it, if that did
    /// not end meanwhile.
    pub fn take_kept(&self, name: &str) -> Result<Place, u64> {
        self.free(name, true).ok_or_else(|| self.again())
    }

    fn again(&self) -> u64 {
        record::unix(self.house.now()) + AGAIN_S
    }

    fn free(&self, name: &str, kept: bool) -> Option<Place> {
        let (mut taken, now) = (self.taken(), Instant::now());
        taken.places.retain(|place| place.until.is_none_or(|until| now < until));
        if let Some(at) = taken.places.iter().position(|place| place.name == name) {
            if taken.places[at].until.is_none() || !kept {
                return None;
            }
            taken.places.remove(at);
        }
        if taken.places.len() >= TRANSFERS {
            return None;
        }
        taken.last += 1;
        let number = taken.last;
        taken.places.push(Taking { number, name: name.into(), until: None });
        Some(Place { places: self.clone(), number })
    }

    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(super) fn count(&self) -> usize {
        self.taken().places.len()
    }
}

impl Place {
    /// Keeps the place for the upload that comes now.
    pub fn keep(mut self) {
        if let Some(place) = self.places.taken().places.iter_mut().find(|place| place.number == self.number) {
            place.until = Some(Instant::now() + KEPT);
        }
        // The first place has the number 1: with this one nothing goes.
        self.number = 0;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.places.taken().places.retain(|place| place.number != self.number);
    }
}
