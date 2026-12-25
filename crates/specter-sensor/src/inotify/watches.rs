//! The kernel watches an [`InotifyWatcher`](super::InotifyWatcher) holds, by slot and by watch
//! descriptor, and what each slot's records said since a drain last took them.

use crate::held::{Notes, WatchedObject};
use slotmap::SecondaryMap;
use smallvec::SmallVec;
use specter_core::ResourceId;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// A slot's watch: the descriptor the slot hears by, and what the watch holds of the inode under
/// the slot's own name.
#[derive(Debug)]
pub(super) struct InotifyEntry {
    pub(super) wd: libc::c_int,
    pub(super) held: WatchedObject,
}

/// Each slot's watch, and each watch descriptor's way back to its slots: a record names its watch
/// by descriptor alone, carrying no userdata as a kqueue note does. The two maps move together, and
/// what a slot's records said goes with its watch.
#[derive(Debug, Default)]
pub(super) struct Watches {
    by_resource: SecondaryMap<ResourceId, InotifyEntry>,
    /// Each live descriptor's slots: every one whose name holds the inode, for the kernel keeps one
    /// watch an inode, whatever names it has. None only inside the bind that is to place one.
    /// Descriptors are dense small integers, and a lookup here costs nothing beside the `read` that
    /// brought the record.
    by_wd: BTreeMap<libc::c_int, SmallVec<[ResourceId; 1]>>,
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
    /// What each slot's watch said in the records read since a drain last took them: reads inside a
    /// run of calls gather them between drains.
    notes: Notes,
}

impl Watches {
    /// How many watches the kernel holds: one an inode, however many slots hear by it.
    pub(super) fn len(&self) -> usize {
        self.by_wd.len()
    }

    /// What the watch `id` holds has of its inode, where `wd` is the descriptor it hears by.
    pub(super) fn held_by(
        &mut self, id: ResourceId, wd: libc::c_int,
    ) -> Option<&mut WatchedObject> {
        self.by_resource.get_mut(id).filter(|entry| entry.wd == wd).map(|entry| &mut entry.held)
    }

    /// Note `wd`, which an add has just handed back.
    pub(super) fn note_add(&mut self, wd: libc::c_int) {
        self.highest_wd = self.highest_wd.max(wd);
        self.by_wd.entry(wd).or_default();
    }

    /// `id`, which holds no watch, hears by `wd` from now, beside the slots that do already, and
    /// holds `held` by it.
    pub(super) fn place(&mut self, id: ResourceId, wd: libc::c_int, held: WatchedObject) {
        self.by_wd.entry(wd).or_default().push(id);
        let displaced = self.by_resource.insert(id, InotifyEntry { wd, held });
        debug_assert!(displaced.is_none(), "{id:?} is placed over the watch it holds");
    }

    /// `id` holds no watch from now, and what its records said goes with it, as a kqueue descriptor
    /// closing drops its queued note. A watch the kernel reaped is no watch let go: what its records
    /// said is the drain's to tell ([`Self::gather`]). The descriptor `id` heard by is handed back,
    /// for the kernel's release where no other slot does ([`Self::drop_unheard`]).
    pub(super) fn remove(&mut self, id: ResourceId) -> Option<libc::c_int> {
        self.notes.forget(id);
        let wd = self.by_resource.remove(id)?.wd;
        if let Some(slots) = self.by_wd.get_mut(&wd) {
            slots.retain(|slot| *slot != id);
        }
        Some(wd)
    }

    /// `wd` goes where no slot hears by it, and the records queued for it are dropped until its
    /// `IN_IGNORED`: whether it went, for the kernel to be told.
    pub(super) fn drop_unheard(&mut self, wd: libc::c_int) -> bool {
        match self.by_wd.entry(wd) {
            Entry::Occupied(slots) if slots.get().is_empty() => {
                slots.remove();
                self.draining.insert(wd);
                true
            }
            _ => false,
        }
    }

    /// A record of `wd`, carrying `mask`, was read: it is noted under each slot that hears by it. A
    /// record of a watch let go or reaped is for none: one queued before its `IN_IGNORED`; the
    /// `IN_IGNORED` itself, which ends a release, and reaps the watch where the kernel removed it
    /// unasked (its inode deleted or unmounted, the departure read before it); and one the kernel
    /// queues after it, while another task's event on the inode races the removal.
    pub(super) fn gather(&mut self, wd: libc::c_int, mask: u32) {
        if mask & libc::IN_IGNORED != 0 {
            if !self.draining.remove(&wd) {
                for id in self.by_wd.remove(&wd).into_iter().flatten() {
                    self.by_resource.remove(id);
                }
            }
            return;
        }
        if self.draining.contains(&wd) {
            return;
        }
        let Some(slots) = self.by_wd.get(&wd) else {
            debug_assert!(wd <= self.highest_wd, "inotify record of a wd no add returned ({wd})");
            tracing::trace!(
                wd,
                mask = format_args!("{mask:#x}"),
                "inotify record of a released watch; dropping"
            );
            return;
        };
        for &id in slots {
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
}

#[cfg(test)]
mod tests {
    use super::Watches;
    use crate::held::WatchedObject;
    use specter_core::testkit::key;
    use specter_core::{ClassSet, EntryStat, ResourceId};
    use std::path::Path;
    use std::sync::Arc;

    /// What a watch on `/` holds: the table reads nothing of it.
    fn held() -> WatchedObject {
        let metadata = std::fs::symlink_metadata("/").expect("a look at /");
        let stat = EntryStat::from_metadata(&metadata).expect("/ is a directory");
        WatchedObject::new(Arc::from(Path::new("/")), stat, &metadata, ClassSet::EMPTY)
    }

    /// A table whose slots each hear by the descriptor beside them, as adds handed them back.
    fn hearing<const N: usize>(slots: [(ResourceId, libc::c_int); N]) -> Watches {
        let mut watches = Watches::default();
        for (id, wd) in slots {
            watches.note_add(wd);
            watches.place(id, wd, held());
        }
        watches
    }

    /// Each slot's records since this was last asked, beside the descriptor it hears by.
    fn told(watches: &mut Watches) -> Vec<(ResourceId, u32, Option<libc::c_int>)> {
        let mut told = Vec::new();
        watches.take_notes(|id, mask, entry| told.push((id, mask, entry.map(|entry| entry.wd))));
        told
    }

    /// Two slots on one inode hear by its one descriptor, a record told to each, and it is counted
    /// once. It goes with the last slot that hears by it, and no sooner; one an add handed back for
    /// a bind that placed no watch goes at once.
    #[test]
    fn a_descriptor_goes_with_the_last_slot_that_hears_by_it() {
        let [a, b] = [key(1), key(2)];
        let mut watches = hearing([(a, 1), (b, 1)]);
        assert_eq!(watches.len(), 1);
        watches.gather(1, libc::IN_MODIFY);
        let each = [(a, libc::IN_MODIFY, Some(1)), (b, libc::IN_MODIFY, Some(1))];
        assert_eq!(told(&mut watches), each);

        assert_eq!(watches.remove(a), Some(1));
        assert!(!watches.drop_unheard(1), "b hears by it still");
        watches.gather(1, libc::IN_MODIFY);
        assert_eq!(told(&mut watches), each[1..]);
        assert_eq!(watches.remove(b), Some(1));
        assert!(watches.drop_unheard(1));

        watches.note_add(2);
        assert!(watches.drop_unheard(2), "no slot was placed by it");
        assert_eq!(watches.len(), 0);
    }

    /// A slot's own watch is told by the descriptor it hears by, whatever inode number another
    /// descriptor's holds: ext4 hands a freed one to the next file made at the name.
    #[test]
    fn a_slots_own_watch_is_told_by_its_descriptor() {
        let [a, b] = [key(1), key(2)];
        let mut watches = hearing([(a, 1), (b, 2)]);
        assert!(watches.held_by(a, 1).is_some());
        assert!(watches.held_by(a, 2).is_none(), "b's, on the same inode number");
        assert!(watches.held_by(key(3), 1).is_none(), "a slot that holds none");
    }

    /// What a slot's records said goes with its watch: one that lets go hands over nothing of it,
    /// nor does one placed anew but what its new watch says, in the place the slot was first named,
    /// while a slot whose watch stands hands over its own, another slot let go beside it or none.
    #[test]
    fn a_watch_that_goes_takes_what_its_records_said_with_it() {
        let [placed, let_go, beside, kept] = [key(1), key(2), key(3), key(4)];
        let mut watches = hearing([(placed, 1), (let_go, 2), (beside, 2), (kept, 3)]);
        for wd in [1, 2, 3] {
            watches.gather(wd, libc::IN_MODIFY);
        }
        watches.remove(placed);
        watches.place(placed, 4, held());
        watches.gather(4, libc::IN_ATTRIB);
        watches.remove(let_go);

        let expected = [
            (placed, libc::IN_ATTRIB, Some(4)),
            (beside, libc::IN_MODIFY, Some(2)),
            (kept, libc::IN_MODIFY, Some(3)),
        ];
        assert_eq!(told(&mut watches), expected);
    }

    /// The kernel's own removal of a watch takes it from each slot that hears by it, and leaves what
    /// its records had said to the drain.
    #[test]
    fn a_watch_the_kernel_reaps_leaves_each_slot_its_last_word() {
        let [a, b] = [key(1), key(2)];
        let mut watches = hearing([(a, 1), (b, 1)]);
        watches.gather(1, libc::IN_DELETE_SELF);
        watches.gather(1, libc::IN_IGNORED);
        assert_eq!(watches.len(), 0);
        assert_eq!(
            told(&mut watches),
            [(a, libc::IN_DELETE_SELF, None), (b, libc::IN_DELETE_SELF, None)]
        );
    }

    /// At the descriptor counter's wrap, a released descriptor can come back to a new watch while
    /// the old watch's records are still queued: they are dropped, the old watch's `IN_IGNORED` ends
    /// its release and reaps nothing, and the new watch's records after it reach the new slot.
    #[test]
    fn a_wd_handed_back_at_the_wrap_routes_to_its_new_slot_past_the_old_ignored() {
        let [old, new] = [key(1), key(2)];
        let mut watches = hearing([(old, 7)]);
        watches.remove(old);
        assert!(watches.drop_unheard(7));
        watches.note_add(7);
        watches.place(new, 7, held());
        watches.gather(7, libc::IN_MODIFY);
        assert_eq!(told(&mut watches), [], "the old watch's record");
        watches.gather(7, libc::IN_IGNORED);
        watches.gather(7, libc::IN_MODIFY);
        assert_eq!(told(&mut watches), [(new, libc::IN_MODIFY, Some(7))], "the new watch's");
    }
}
