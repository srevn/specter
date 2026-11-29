//! The kernel watches an [`InotifyWatcher`](super::InotifyWatcher) holds, by slot and by watch
//! descriptor.

use crate::bind::Kind;
use slotmap::SecondaryMap;
use specter_core::{FsIdentity, ResourceId};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// A slot's watch: its watch descriptor; the mask last passed to `inotify_add_watch` (directional
/// flags such as `IN_ONLYDIR` included), which an add through a second link replaces and the watcher
/// gives back; the watched inode's kind, which never changes while the entry lives; and the slot's
/// name and the inode's identity, by which another slot's add that reaches the inode tells a second
/// link from the inode moved to its own name.
#[derive(Debug, Clone)]
pub(super) struct InotifyEntry {
    pub(super) wd: libc::c_int,
    pub(super) mask: u32,
    pub(super) kind: Kind,
    pub(super) path: Arc<Path>,
    pub(super) id: FsIdentity,
}

/// Each slot's watch, and each watch descriptor's way back to its slot: a record names its watch by
/// descriptor alone, carrying no userdata as a kqueue note does. The two maps move together.
#[derive(Debug, Default)]
pub(super) struct Watches {
    by_resource: SecondaryMap<ResourceId, InotifyEntry>,
    /// The slot each live descriptor is the watch of. Descriptors are dense small integers, and a
    /// lookup here costs nothing beside the `read` that brought the record.
    by_wd: BTreeMap<libc::c_int, ResourceId>,
    /// Descriptors in the "draining" state: `inotify_rm_watch` has been called but the kernel's
    /// `IN_IGNORED` for that descriptor has not yet been read. Records of a draining descriptor are
    /// dropped, and its `IN_IGNORED` reaps the flag. This closes a wd-reuse race — a subsequent
    /// `inotify_add_watch` may return the same descriptor before userspace observes the `IN_IGNORED`,
    /// and pre-rm records on the old inode would otherwise mis-attribute to the freshly attached
    /// slot.
    draining: BTreeSet<libc::c_int>,
    /// The highest descriptor an add has handed back. The kernel queues records only for the
    /// descriptors its adds returned, so a record of an unmapped one at or below it belongs to a
    /// watch let go or reaped, and one above it is a routing desync.
    highest_wd: libc::c_int,
    /// Slots whose watch another slot took, each owed its departure ([`Self::place`]).
    owed: Vec<ResourceId>,
}

impl Watches {
    /// The watch `r` holds.
    pub(super) fn get(&self, r: ResourceId) -> Option<&InotifyEntry> {
        self.by_resource.get(r)
    }

    /// The watch `r` holds, to set its mask.
    pub(super) fn get_mut(&mut self, r: ResourceId) -> Option<&mut InotifyEntry> {
        self.by_resource.get_mut(r)
    }

    /// The slot whose watch `wd` is.
    pub(super) fn owner(&self, wd: libc::c_int) -> Option<ResourceId> {
        self.by_wd.get(&wd).copied()
    }

    /// Note `wd`, which an add has just handed back.
    pub(super) fn added(&mut self, wd: libc::c_int) {
        self.highest_wd = self.highest_wd.max(wd);
    }

    /// `r` holds `entry`'s watch from now, a watch that was not `r`'s. Where it was another slot's,
    /// that slot holds none, and is owed its departure: the inode left its name, and a departure
    /// queued on the watch would now be read as `r`'s. The watch `r` held before routes nowhere:
    /// its descriptor is returned, for the kernel's release.
    pub(super) fn place(&mut self, r: ResourceId, entry: InotifyEntry) -> Option<libc::c_int> {
        self.withdraw(r);
        if let Some(from) = self.by_wd.insert(entry.wd, r) {
            debug_assert_ne!(from, r, "a placed watch is new to its slot");
            self.by_resource.remove(from);
            self.owed.push(from);
        }
        let held = self.by_resource.insert(r, entry)?;
        self.unroute(held.wd);
        Some(held.wd)
    }

    /// `r` holds no watch from now. The one it held routes nowhere: its descriptor is returned, for
    /// the kernel's release.
    pub(super) fn remove(&mut self, r: ResourceId) -> Option<libc::c_int> {
        self.withdraw(r);
        let held = self.by_resource.remove(r)?;
        self.unroute(held.wd);
        Some(held.wd)
    }

    /// The slots owed a departure since this was last asked, each once.
    pub(super) fn take_owed(&mut self) -> impl Iterator<Item = ResourceId> + '_ {
        self.owed.drain(..)
    }

    /// `r` is owed no departure: it holds a watch again, or none is wanted. A watch let go takes
    /// what was queued on it with it, as a kqueue descriptor closing does.
    fn withdraw(&mut self, r: ResourceId) {
        self.owed.retain(|&owed| owed != r);
    }

    /// `wd` routes nowhere from now, and the records queued for it are dropped until its
    /// `IN_IGNORED`.
    pub(super) fn unroute(&mut self, wd: libc::c_int) {
        self.draining.insert(wd);
        self.by_wd.remove(&wd);
    }

    /// The slot a record of `wd`, carrying `mask`, is for, with its watch's kind. A record of a watch
    /// let go or reaped is for none: one queued before its `IN_IGNORED`; the `IN_IGNORED` itself,
    /// which ends a release, and reaps the watch where the kernel removed it unasked (its inode
    /// deleted or unmounted, the departure already read); and one the kernel queues after it, while
    /// another task's event on the inode races the removal.
    pub(super) fn route(&mut self, wd: libc::c_int, mask: u32) -> Option<(ResourceId, Kind)> {
        if mask & libc::IN_IGNORED != 0 {
            if !self.draining.remove(&wd)
                && let Some(r) = self.by_wd.remove(&wd)
            {
                self.by_resource.remove(r);
            }
            return None;
        }
        if self.draining.contains(&wd) {
            return None;
        }
        let Some(&r) = self.by_wd.get(&wd) else {
            debug_assert!(wd <= self.highest_wd, "inotify record of a wd no add returned ({wd})");
            tracing::trace!(
                wd,
                mask = format_args!("{mask:#x}"),
                "inotify record of a released watch; dropping"
            );
            return None;
        };
        let held = self.by_resource.get(r);
        debug_assert!(held.is_some(), "inotify wd {wd} maps to {r:?}, which holds no entry");
        held.map(|entry| (r, entry.kind))
    }
}

#[cfg(test)]
mod tests {
    use super::{InotifyEntry, Watches};
    use crate::bind::Kind;
    use slotmap::SlotMap;
    use specter_core::{FsIdentity, ResourceId};
    use std::path::Path;
    use std::sync::Arc;

    fn entry(wd: libc::c_int) -> InotifyEntry {
        let id = FsIdentity::synthetic(u64::from(wd.unsigned_abs()), 0);
        InotifyEntry { wd, mask: 0, kind: Kind::File, path: Arc::from(Path::new("/w")), id }
    }

    fn slots<const N: usize>() -> [ResourceId; N] {
        let mut slots = SlotMap::<ResourceId, ()>::with_key();
        std::array::from_fn(|_| slots.insert(()))
    }

    /// A watch placed over another slot's routes to its new slot alone, and the slot it was taken
    /// from is owed its departure, once.
    #[test]
    fn a_watch_placed_over_another_slots_owes_that_slot_its_departure() {
        let [a, b] = slots();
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
        let [a, b, c] = slots();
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
}
