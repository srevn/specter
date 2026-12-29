//! The watcher as the thread waits for it ([`PacedWatcher`]): by its descriptor or, while it is busy,
//! by the clock.

use super::reactor::{Interest, Wake};
use specter_core::WatcherEvent;
use specter_sensor::FsWatcher;
use std::io;
use std::time::Instant;

/// The watcher, and how lately its drains read a record.
///
/// A lone record, and records further apart than a pace ([`FsWatcher::PACE`]), end the wait as they
/// come. Records closer than that cost a drain a pace, and one more that reads none once they stop.
/// Every tick drains it, whatever ended the wait, so no record waits past a pace.
pub(super) struct PacedWatcher<W> {
    watcher: W,
    /// A pace past the last drain that read a record.
    until: Instant,
    /// From a drain that reads a record before `until`, to one past it that reads none.
    busy: bool,
}

impl<W: FsWatcher> PacedWatcher<W> {
    pub(super) fn new(watcher: W) -> Self {
        Self { watcher, until: Instant::now(), busy: false }
    }

    /// What the watches told since the last drain ([`FsWatcher::drain_ready`]).
    ///
    /// # Errors
    ///
    /// The watcher's, its kind kept: the watcher is of no use past one.
    pub(super) fn drain(&mut self) -> io::Result<Vec<WatcherEvent>> {
        let mut events = Vec::new();
        let read = self.watcher.drain_ready(&mut events).map_err(|error| {
            io::Error::new(error.kind(), format!("watcher drain failed: {error}"))
        })?;
        let now = Instant::now();
        if read > 0 {
            self.busy |= now < self.until;
            self.until = now + W::PACE;
        } else {
            self.busy &= now < self.until;
        }
        Ok(events)
    }

    /// What brings the thread back to it: at once where it owes what a call read off its queue
    /// ([`FsWatcher::owes`]), which no descriptor tells of; its pace while it is busy; else a record.
    pub(super) fn waits_for(&self) -> Wake<'_> {
        if self.watcher.owes() {
            Wake::Now
        } else if self.busy {
            Wake::Due(self.until)
        } else {
            Wake::Ready(self.watcher.as_fd(), Interest::READABLE)
        }
    }

    /// The watcher itself, for a step ([`specter_engine::Engine::step`]), and to be asked what it
    /// holds. Its drain stays [`Self::drain`]'s.
    pub(super) const fn lend(&mut self) -> &mut W {
        &mut self.watcher
    }
}

#[cfg(test)]
mod tests {
    use super::PacedWatcher;
    use crate::driver::reactor::Wake;
    use specter_core::{ClassSet, FsEvent, ResourceId};
    use specter_sensor::testkit::PacedMockFsWatcher;
    use std::thread;
    use std::time::Instant;

    /// When `watcher` is next read though nothing comes, once a drain has read `records` off it:
    /// none where a record is what it is waited for by.
    fn due_after(
        records: usize, watcher: &mut PacedWatcher<PacedMockFsWatcher>,
    ) -> Option<Instant> {
        for _ in 0..records {
            let write = FsEvent::Changed(ClassSet::CONTENT);
            watcher.lend().0.inject(ResourceId::default(), write);
        }
        assert_eq!(watcher.drain().expect("a drain").len(), records);
        match watcher.waits_for() {
            Wake::Due(at) => Some(at),
            Wake::Ready(..) => None,
            Wake::Now => panic!("it owes nothing"),
        }
    }

    /// A lone record leaves the watcher to its descriptor. One within a pace of the last has it read
    /// as the pace ends, and each found by then a pace later; a drain past the end that finds none
    /// leaves it to its descriptor again, and one before it does not.
    #[test]
    fn records_within_a_pace_are_waited_for_by_the_clock_until_a_pace_is_still() {
        let mut watcher = PacedWatcher::new(PacedMockFsWatcher::default());
        assert_eq!(due_after(1, &mut watcher), None, "a lone one");
        let until = due_after(1, &mut watcher).expect("the second is within a pace");
        let moved = due_after(1, &mut watcher).expect("and so is the third");
        assert!(moved > until, "which moves the end on");
        assert_eq!(due_after(0, &mut watcher), Some(moved), "before the end");

        thread::sleep(moved.saturating_duration_since(Instant::now()));
        let moved = due_after(1, &mut watcher).expect("one at the end keeps it by the clock");
        thread::sleep(moved.saturating_duration_since(Instant::now()));
        assert_eq!(due_after(0, &mut watcher), None, "past the end");
        assert_eq!(due_after(1, &mut watcher), None, "a lone one again");
    }
}
