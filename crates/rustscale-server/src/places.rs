//! Places for connections whose clients have yet to prove who they are.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustscale_core::Source;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::clients::SAY_AGAIN;

/// Places for connections that have yet to prove who they are, in all and
/// for clients at one address. Nobody is refused one: a new connection
/// takes the place of the oldest. Proving a key takes a moment, so a
/// client that means to is not the oldest, however many do not.
#[derive(Debug)]
pub(crate) struct Places {
    /// What takes a place, for the log.
    what: &'static str,
    in_all: usize,
    per_source: usize,
    taken: Mutex<Taken>,
}

#[derive(Debug, Default)]
struct Taken {
    next: u64,
    /// By number, which is by age.
    places: BTreeMap<u64, (Option<Source>, Arc<Notify>)>,
    by_source: HashMap<Source, BTreeSet<u64>>,
    said: Option<Instant>,
}

/// One of the [`Places`]. Dropping it gives it back.
#[derive(Debug)]
pub(crate) struct Place {
    places: Arc<Places>,
    number: u64,
    lost: Arc<Notify>,
}

impl Places {
    pub(crate) fn new(what: &'static str, in_all: usize, per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            what,
            in_all,
            per_source,
            taken: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take a place for a client at `source`, from the oldest at the same
    /// address if that has all it may, or else from the oldest of all.
    pub(crate) fn take(self: &Arc<Self>, source: Option<Source>) -> Place {
        let mut taken = self.lock();
        let of_source = source.and_then(|source| taken.by_source.get(&source));
        let oldest = match of_source {
            Some(places) if places.len() >= self.per_source => places.first().copied(),
            _ if taken.places.len() >= self.in_all => taken.places.keys().next().copied(),
            _ => None,
        };
        if let Some(lost) = oldest.and_then(|oldest| taken.remove(oldest)) {
            lost.notify_one();
            let now = Instant::now();
            if taken.said.is_none_or(|said| now >= said + SAY_AGAIN) {
                taken.said = Some(now);
                tracing::warn!(
                    ?source,
                    "closing the oldest {}: too many at once",
                    self.what
                );
            }
        }
        let number = taken.next;
        taken.next += 1;
        let lost = Arc::new(Notify::new());
        taken.places.insert(number, (source, Arc::clone(&lost)));
        if let Some(source) = source {
            taken.by_source.entry(source).or_default().insert(number);
        }
        Place {
            places: Arc::clone(self),
            number,
            lost,
        }
    }

    #[cfg(test)]
    pub(crate) fn taken(&self) -> usize {
        self.lock().places.len()
    }
}

impl Taken {
    fn remove(&mut self, number: u64) -> Option<Arc<Notify>> {
        let (source, lost) = self.places.remove(&number)?;
        if let Some(source) = source
            && let Some(numbers) = self.by_source.get_mut(&source)
        {
            numbers.remove(&number);
            if numbers.is_empty() {
                self.by_source.remove(&source);
            }
        }
        Some(lost)
    }
}

impl Place {
    /// Returns once a newer connection has taken this place.
    pub(crate) async fn lost(&self) {
        self.lost.notified().await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.places.lock().remove(self.number);
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[tokio::test]
    async fn the_oldest_gives_its_place_to_a_new_connection() {
        let places = Places::new("tests", 3, 2);
        let source = |text: &str| Some(text.parse::<IpAddr>().unwrap().into());
        let (a, b) = (source("192.0.2.1"), source("192.0.2.2"));
        let lost = |place: &Place| {
            let mut lost = std::pin::pin!(place.lost());
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            lost.as_mut().poll(&mut context).is_ready()
        };
        let other = places.take(b);
        let first = places.take(a);
        let second = places.take(a);
        // Its address has all it may, so an older one elsewhere stays.
        let third = places.take(a);
        assert!(lost(&first));
        assert!(!lost(&other) && !lost(&second) && !lost(&third));
        // One that has lost its place gives nobody else's back.
        drop(first);
        assert_eq!(places.lock().places.len(), 3);
        // All are taken: the oldest of all goes.
        let unknown = places.take(None);
        assert!(lost(&other));
        assert!(!lost(&second) && !lost(&third) && !lost(&unknown));
        drop((other, second, third, unknown));
        assert!(places.lock().places.is_empty());
        assert!(places.lock().by_source.is_empty());
    }
}
