//! The kernel watches an [`InotifyWatcher`](super::InotifyWatcher) holds, by slot and by watch
//! descriptor, and what each slot's records said since a drain last took them.

use crate::held::{Notes, WatchedObject};
use slotmap::SecondaryMap;
use smallvec::SmallVec;
use specter_core::{FsIdentity, ResourceId};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

/// A slot's watch: the descriptor the slot hears by, and what the watch holds of the inode under
/// the slot's own name.
#[derive(Debug)]
pub(super) struct InotifyEntry {
    pub(super) wd: libc::c_int,
    pub(super) held: WatchedObject,
}

/// The kernel's one watch of an inode, whatever names the inode has.
#[derive(Debug, Default)]
struct KernelWatch {
    /// What the kernel is known to hear by it: what its adds have asked for since the queue last
    /// overflowed, whichever slot's. None narrows it, so a class a slot gave up is heard still.
    heard: u32,
    /// Each slot that hears by it, its name one of the inode's. None only inside the bind that is
    /// to place one.
    slots: SmallVec<[ResourceId; 1]>,
}

/// Each slot's watch, and each watch descriptor's way back to its slots: a record names its watch
/// by descriptor alone, carrying no userdata as a kqueue note does. The two maps move together, and
/// what a slot's records said goes with its watch.
#[derive(Debug, Default)]
pub(super) struct Watches {
    by_resource: SecondaryMap<ResourceId, InotifyEntry>,
    /// Each live descriptor's watch. Descriptors are dense small integers, and a lookup here costs
    /// nothing beside the `read` that brought the record.
    by_wd: BTreeMap<libc::c_int, KernelWatch>,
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

    /// What the watch `id` holds has of its inode, where that is `fs_id` and the kernel is known to
    /// hear all of `mask` of it: such a watch wants no add.
    pub(super) fn standing(
        &mut self, id: ResourceId, fs_id: FsIdentity, mask: u32,
    ) -> Option<&mut WatchedObject> {
        let InotifyEntry { wd, held } = self.by_resource.get_mut(id)?;
        let heard = self.by_wd.get(wd)?.heard;
        (held.id() == fs_id && mask & !heard == 0).then_some(held)
    }

    /// What the watch `id` holds has of its inode, where `wd` is the descriptor it hears by.
    pub(super) fn held_by(
        &mut self, id: ResourceId, wd: libc::c_int,
    ) -> Option<&mut WatchedObject> {
        self.by_resource.get_mut(id).filter(|entry| entry.wd == wd).map(|entry| &mut entry.held)
    }

    /// An add for `mask` has just handed back `wd`: the kernel hears that much by it from now, beside
    /// what it did.
    pub(super) fn note_add(&mut self, wd: libc::c_int, mask: u32) {
        self.highest_wd = self.highest_wd.max(wd);
        self.by_wd.entry(wd).or_default().heard |= mask;
    }

    /// The queue overflowed, and what it lost may be the word that the kernel took a watch down,
    /// whichever: nothing is known to be heard by any, until an add answers for it.
    pub(super) fn note_overflow(&mut self) {
        for watch in self.by_wd.values_mut() {
            watch.heard = 0;
        }
    }

    /// `id`, which holds no watch, hears by `wd` from now, beside the slots that do already, and
    /// holds `held` by it.
    pub(super) fn place(&mut self, id: ResourceId, wd: libc::c_int, held: WatchedObject) {
        self.by_wd.entry(wd).or_default().slots.push(id);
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
        if let Some(watch) = self.by_wd.get_mut(&wd) {
            watch.slots.retain(|slot| *slot != id);
        }
        Some(wd)
    }

    /// `wd` goes where no slot hears by it: whether it went, for the kernel to be told.
    pub(super) fn drop_unheard(&mut self, wd: libc::c_int) -> bool {
        match self.by_wd.entry(wd) {
            Entry::Occupied(watch) if watch.get().slots.is_empty() => {
                watch.remove();
                true
            }
            _ => false,
        }
    }

    /// A record of `wd`, carrying `mask`, was read: it is noted under each slot that hears by it.
    /// Its `IN_IGNORED` is noted under none: it takes the watch from each where the kernel removed
    /// it unasked, its inode deleted or unmounted, the departure read before it. A record of a watch
    /// let go or reaped is for none either: one queued before that `IN_IGNORED`, and one the kernel
    /// queues after it, while another task's event on the inode races the removal.
    pub(super) fn gather(&mut self, wd: libc::c_int, mask: u32) {
        if mask & libc::IN_IGNORED != 0 {
            for id in self.by_wd.remove(&wd).into_iter().flat_map(|watch| watch.slots) {
                self.by_resource.remove(id);
            }
            return;
        }
        let Some(watch) = self.by_wd.get(&wd) else {
            debug_assert!(wd <= self.highest_wd, "inotify record of a wd no add returned ({wd})");
            tracing::trace!(
                wd,
                mask = format_args!("{mask:#x}"),
                "inotify record of a released watch; dropping"
            );
            return;
        };
        for &id in &watch.slots {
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

    /// What a watch on `/` holds.
    fn held() -> WatchedObject {
        let metadata = std::fs::symlink_metadata("/").expect("a look at /");
        let stat = EntryStat::from_metadata(&metadata).expect("/ is a directory");
        WatchedObject::new(Arc::from(Path::new("/")), stat, &metadata, ClassSet::EMPTY)
    }

    /// A table whose slots each hear by the descriptor beside them, as adds handed them back.
    fn hearing<const N: usize>(slots: [(ResourceId, libc::c_int); N]) -> Watches {
        let mut watches = Watches::default();
        for (id, wd) in slots {
            watches.note_add(wd, 0);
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

        watches.note_add(2, 0);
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
}
