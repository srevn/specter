//! The kernel watches an [`InotifyWatcher`](super::InotifyWatcher) holds, by slot and by watch
//! descriptor, and what each one's records said since a drain last took them.

use crate::held::{Notes, WatchedObject};
use slotmap::SecondaryMap;
use specter_core::ResourceId;
use std::collections::{BTreeMap, BTreeSet};

/// A slot's watch: its watch descriptor, and what the watch holds of the inode, whose name and
/// identity tell another slot's add that reaches the inode a second link from the inode moved to
/// its own name. It is registered for the mask its held classes translate to, which an add through
/// a second link replaces and the watcher gives back.
#[derive(Debug)]
pub(super) struct InotifyEntry {
    pub(super) wd: libc::c_int,
    pub(super) held: WatchedObject,
}

/// Each slot's watch, and each watch descriptor's way back to its slot: a record names its watch by
/// descriptor alone, carrying no userdata as a kqueue note does. The two maps move together, and
/// what a watch's records said goes with the watch.
#[derive(Debug, Default)]
pub(super) struct Watches {
    by_resource: SecondaryMap<ResourceId, InotifyEntry>,
    /// The slot each live descriptor is the watch of. Descriptors are dense small integers, and a
    /// lookup here costs nothing beside the `read` that brought the record.
    by_wd: BTreeMap<libc::c_int, ResourceId>,
    /// Descriptors released whose `IN_IGNORED` has not been read: their records are dropped, and
    /// the `IN_IGNORED` ends the release rather than reaping a watch. The kernel hands descriptors
    /// out cyclically, so a released one comes back only once its counter wraps. Then a new watch
    /// can hold it while the old watch's records are still queued: without the set, they would be
    /// read as the new watch's, and the old watch's `IN_IGNORED` would take the new watch from its
    /// slot. Short of the wrap, a released descriptor maps to no slot, and that alone drops its
    /// records.
    draining: BTreeSet<libc::c_int>,
    /// The highest descriptor an add has handed back. The kernel queues records only for the
    /// descriptors its adds returned, so a record of an unmapped one at or below it belongs to a
    /// watch let go or reaped, and one above it is a routing desync.
    highest_wd: libc::c_int,
    /// Slots whose watch another slot took, each owed its departure ([`Self::place`]).
    owed: Vec<ResourceId>,
    /// What each slot's watch said in the records read since a drain last took them: reads inside a
    /// run of calls gather them between drains.
    notes: Notes,
}

impl Watches {
    /// How many slots hold a watch: one a watch descriptor.
    pub(super) fn len(&self) -> usize {
        self.by_resource.len()
    }

    /// The watch `id` holds.
    pub(super) fn get(&self, id: ResourceId) -> Option<&InotifyEntry> {
        self.by_resource.get(id)
    }

    /// The watch `id` holds, to set its classes or judge its records.
    pub(super) fn get_mut(&mut self, id: ResourceId) -> Option<&mut InotifyEntry> {
        self.by_resource.get_mut(id)
    }

    /// The slot whose watch `wd` is.
    pub(super) fn owner(&self, wd: libc::c_int) -> Option<ResourceId> {
        self.by_wd.get(&wd).copied()
    }

    /// Note `wd`, which an add has just handed back.
    pub(super) fn note_wd(&mut self, wd: libc::c_int) {
        self.highest_wd = self.highest_wd.max(wd);
    }

    /// `id` holds `entry`'s watch from now, a watch that was not `id`'s. Where it was another slot's,
    /// that slot holds none, and is owed its departure: the inode left its name, and a departure
    /// queued on the watch would now be read as `id`'s. What that slot's notes said goes with the
    /// watch it held, as does what `id`'s said. The watch `id` held before routes nowhere: its
    /// descriptor is returned, for the kernel's release.
    pub(super) fn place(&mut self, id: ResourceId, entry: InotifyEntry) -> Option<libc::c_int> {
        self.withdraw(id);
        if let Some(from) = self.by_wd.insert(entry.wd, id) {
            debug_assert_ne!(from, id, "a placed watch is new to its slot");
            self.by_resource.remove(from);
            self.notes.forget(from);
            self.owed.push(from);
        }
        let displaced = self.by_resource.insert(id, entry)?;
        self.unroute(displaced.wd);
        Some(displaced.wd)
    }

    /// `id` holds no watch from now. The one it held routes nowhere: its descriptor is returned,
    /// for the kernel's release.
    pub(super) fn remove(&mut self, id: ResourceId) -> Option<libc::c_int> {
        self.withdraw(id);
        let removed = self.by_resource.remove(id)?;
        self.unroute(removed.wd);
        Some(removed.wd)
    }

    /// Whether a slot is owed a departure.
    pub(super) const fn owes(&self) -> bool {
        !self.owed.is_empty()
    }

    /// The slots owed a departure since this was last asked, each once.
    pub(super) fn take_owed(&mut self) -> impl Iterator<Item = ResourceId> + '_ {
        self.owed.drain(..)
    }

    /// A record of `wd`, carrying `mask`, was read: it is noted under the slot it is for
    /// ([`Self::route`]).
    pub(super) fn gather(&mut self, wd: libc::c_int, mask: u32) {
        if let Some(id) = self.route(wd, mask) {
            self.notes.gather(id, mask);
        }
    }

    /// Hand `judge` each slot's notes since a drain last took them, in the order the slots were first
    /// named, with the watch the slot holds: none where the kernel reaped it as its records were
    /// read.
    pub(super) fn take_notes(
        &mut self, mut judge: impl FnMut(ResourceId, u32, Option<&mut InotifyEntry>),
    ) {
        for (id, mask) in self.notes.take() {
            judge(id, mask, self.by_resource.get_mut(id));
        }
    }

    /// `id` is owed nothing: it holds a watch again, or none is wanted. A watch let go takes what
    /// was queued on it with it, as a kqueue descriptor closing does, and what a read took off the
    /// queue for it too. A watch the kernel reaped is no watch let go: what its records said is the
    /// drain's to tell ([`Self::route`]).
    fn withdraw(&mut self, id: ResourceId) {
        self.owed.retain(|&owed| owed != id);
        self.notes.forget(id);
    }

    /// `wd` routes nowhere from now, and the records queued for it are dropped until its
    /// `IN_IGNORED`.
    pub(super) fn unroute(&mut self, wd: libc::c_int) {
        self.draining.insert(wd);
        self.by_wd.remove(&wd);
    }

    /// The slot a record of `wd`, carrying `mask`, is for. A record of a watch let go or reaped is
    /// for none: one queued before its `IN_IGNORED`; the `IN_IGNORED` itself, which ends a release,
    /// and reaps the watch where the kernel removed it unasked (its inode deleted or unmounted, the
    /// departure read before it); and one the kernel queues after it, while another task's event on
    /// the inode races the removal.
    fn route(&mut self, wd: libc::c_int, mask: u32) -> Option<ResourceId> {
        if mask & libc::IN_IGNORED != 0 {
            if !self.draining.remove(&wd)
                && let Some(id) = self.by_wd.remove(&wd)
            {
                self.by_resource.remove(id);
            }
            return None;
        }
        if self.draining.contains(&wd) {
            return None;
        }
        let Some(&id) = self.by_wd.get(&wd) else {
            debug_assert!(wd <= self.highest_wd, "inotify record of a wd no add returned ({wd})");
            tracing::trace!(
                wd,
                mask = format_args!("{mask:#x}"),
                "inotify record of a released watch; dropping"
            );
            return None;
        };
        debug_assert!(
            self.by_resource.contains_key(id),
            "inotify wd {wd} maps to {id:?}, which holds no entry"
        );
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::{InotifyEntry, Watches};
    use crate::held::WatchedObject;
    use specter_core::testkit::key;
    use specter_core::{ClassSet, EntryStat};
    use std::path::Path;
    use std::sync::Arc;

    /// The watch `wd`, on `/`: the table reads nothing of what a watch holds.
    fn entry(wd: libc::c_int) -> InotifyEntry {
        let metadata = std::fs::symlink_metadata("/").expect("a look at /");
        let stat = EntryStat::from_metadata(&metadata).expect("/ is a directory");
        let held = WatchedObject::new(Arc::from(Path::new("/")), stat, &metadata, ClassSet::EMPTY);
        InotifyEntry { wd, held }
    }

    /// A watch placed over another slot's routes to its new slot alone, and the slot it was taken
    /// from is owed its departure, once.
    #[test]
    fn a_watch_placed_over_another_slots_owes_that_slot_its_departure() {
        let [a, b] = [key(1), key(2)];
        let mut watches = Watches::default();
        assert_eq!(watches.place(a, entry(1)), None);
        assert_eq!(watches.place(b, entry(1)), None, "the watch is not b's to give back");
        assert_eq!(watches.owner(1), Some(b));
        assert!(watches.get(a).is_none(), "a holds no watch");
        assert_eq!(watches.take_owed().collect::<Vec<_>>(), [a]);
        assert_eq!(watches.take_owed().count(), 0, "told once");
    }

    /// A departure is owed to a slot until it lets go of what it watched, or is bound again: what
    /// was queued on its watch would go with the watch.
    #[test]
    fn an_owed_departure_is_withdrawn_where_its_slot_lets_go_or_is_bound_again() {
        let [a, b, c] = [key(1), key(2), key(3)];
        let mut watches = Watches::default();
        watches.place(a, entry(1));
        watches.place(b, entry(1));
        assert_eq!(watches.remove(a), None, "a holds no watch to let go");
        assert_eq!(watches.take_owed().count(), 0, "withdrawn as a lets go");

        watches.place(a, entry(2));
        watches.place(c, entry(2));
        assert_eq!(watches.place(a, entry(3)), None);
        assert_eq!(watches.take_owed().count(), 0, "withdrawn as a is bound again");
    }

    /// What a watch's records said goes with the watch: a slot placed anew, let go or taken over
    /// hands over nothing of it, while a slot whose watch stands hands over its own, and a slot
    /// placed anew what its new watch says, in the place the slot was first named.
    #[test]
    fn a_watch_that_goes_takes_what_its_records_said_with_it() {
        let [placed, let_go, taken, kept, asker] = [key(1), key(2), key(3), key(4), key(5)];
        let mut watches = Watches::default();
        for (resource, wd) in [(placed, 1), (let_go, 2), (taken, 3), (kept, 4)] {
            watches.place(resource, entry(wd));
            watches.gather(wd, libc::IN_MODIFY);
        }
        assert_eq!(watches.place(placed, entry(5)), Some(1));
        assert_eq!(watches.remove(let_go), Some(2));
        assert_eq!(watches.place(asker, entry(3)), None);
        watches.gather(5, libc::IN_ATTRIB);

        let mut told = Vec::new();
        watches.take_notes(|resource, mask, entry| {
            told.push((resource, mask, entry.map(|entry| entry.wd)));
        });
        assert_eq!(told, [(placed, libc::IN_ATTRIB, Some(5)), (kept, libc::IN_MODIFY, Some(4))]);
    }

    /// At the descriptor counter's wrap, a released descriptor can come back to a new watch while
    /// the old watch's records are still queued: they are dropped, the old watch's `IN_IGNORED` ends
    /// its release and reaps nothing, and the new watch's records after it reach the new slot.
    #[test]
    fn a_wd_handed_back_at_the_wrap_routes_to_its_new_slot_past_the_old_ignored() {
        let [old, new] = [key(1), key(2)];
        let mut watches = Watches::default();
        watches.place(old, entry(7));
        assert_eq!(watches.remove(old), Some(7));
        watches.place(new, entry(7));
        assert_eq!(watches.route(7, libc::IN_MODIFY), None, "the old watch's record");
        assert_eq!(watches.route(7, libc::IN_IGNORED), None);
        assert_eq!(watches.route(7, libc::IN_MODIFY), Some(new), "the new watch's");
    }
}
