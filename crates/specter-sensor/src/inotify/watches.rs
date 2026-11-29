//! The kernel watches an [`InotifyWatcher`](super::InotifyWatcher) holds, by slot and by watch
//! descriptor.

use crate::bind::Kind;
use slotmap::SecondaryMap;
use specter_core::ResourceId;
use std::collections::{BTreeMap, BTreeSet};

/// A slot's watch: its watch descriptor; the mask last passed to `inotify_add_watch` (directional
/// flags such as `IN_ONLYDIR` included), which an add through a second link replaces and the watcher
/// gives back; and the watched inode's kind, which never changes while the entry lives.
#[derive(Debug, Clone, Copy)]
pub(super) struct InotifyEntry {
    pub(super) wd: libc::c_int,
    pub(super) mask: u32,
    pub(super) kind: Kind,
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

    /// `r` holds `entry`'s watch from now. The watch it held before routes nowhere: its descriptor
    /// is returned, for the kernel's release.
    pub(super) fn place(&mut self, r: ResourceId, entry: InotifyEntry) -> Option<libc::c_int> {
        self.by_wd.insert(entry.wd, r);
        let held = self.by_resource.insert(r, entry)?;
        self.unroute(held.wd);
        Some(held.wd)
    }

    /// `r` holds no watch from now. The one it held routes nowhere: its descriptor is returned, for
    /// the kernel's release.
    pub(super) fn remove(&mut self, r: ResourceId) -> Option<libc::c_int> {
        let held = self.by_resource.remove(r)?;
        self.unroute(held.wd);
        Some(held.wd)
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
