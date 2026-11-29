//! `InotifyWatcher` — inotify-backed `FsWatcher` impl.
//!
//! Single-threaded: one thread owns the [`InotifyWatcher`] value and drives every
//! [`FsWatcher::watch`] / [`FsWatcher::unwatch`] / [`FsWatcher::drain_ready`] call. The inotify fd
//! is exposed via [`AsFd`] so a reactor can register it for edge-triggered readiness; `drain_ready`
//! is non-blocking and drains the inotify queue to empty on every call (satisfying the edge-triggered
//! contract without caller discipline).
//!
//! # Drop semantics
//!
//! Default field-order drop:
//! - `inotify_fd` ([`OwnedFd`]) drops first → the kernel reaps every per-watch descriptor on this
//!   instance (per `inotify(7)`) and queues the corresponding `IN_IGNORED` records on a stream no
//!   consumer reads (benign).
//! - `by_resource`, `by_wd`, `draining_wds`, `read_buf`, `seen` — heap drops; no syscalls. The
//!   per-resource bookkeeping has no kernel obligation of its own — closing the `inotify_fd` is the
//!   sole deregister signal for every wd on it.
//!
//! # A slot's watch
//!
//! inotify watches an inode: one kernel watch an inode on this instance, whatever names it has, its
//! descriptor the same for every add of that inode. A bind opens the name's object by `O_PATH` —
//! which opens nothing: no FIFO's reader, no device's driver — and adds the watch through that
//! descriptor, so the watch descriptor the kernel hands back is the bind's test
//! ([`InotifyWatcher::bind`]).

use crate::inotify::{ffi, normalize, record, translate};
use crate::{
    FsWatcher, UNWATCHABLE_KIND, WatchFailure, WatchFailureExt, WatcherEvent, kind_of, unbound,
};
use slotmap::SecondaryMap;
use specter_core::{
    ClassSet, EntryStat, FsEvent, OverflowScope, ResourceId, ResourceKind, WatchOutcome,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

/// Drain buffer size in bytes. Per `inotify(7)`, the per-event minimum is `sizeof(struct
/// inotify_event) + NAME_MAX + 1` ≈ 273 bytes; 16 KiB drains a typical event burst in one `read()`
/// syscall and is well above the floor (the kernel returns `EINVAL` on a buffer too small for the
/// next record).
const READ_BUF_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub struct InotifyWatcher {
    /// Single inotify fd for all watches. Owned exclusively by the watcher; close ⇒ kernel
    /// auto-removes every per-watch descriptor (per `inotify(7)`). Exposed through [`AsFd`] so a
    /// reactor can register it for edge-triggered readiness; drop closes the fd and kernel-reaps
    /// every queued event.
    inotify_fd: OwnedFd,

    /// `ResourceId → InotifyEntry`: the slot's watch descriptor and what it is registered for.
    by_resource: SecondaryMap<ResourceId, InotifyEntry>,

    /// `wd → ResourceId`. inotify events don't carry userdata (kqueue's `udata` analogue), so the
    /// watcher pays the storage to route a record's `wd` back to the slot it belongs to. wd values
    /// are dense small integers; at typical watch counts `BTreeMap`'s `O(log n)` lookup sits well
    /// below the per-event syscall cost (`read` / `inotify_add_watch` dominate by orders of
    /// magnitude), and deterministic iteration is free for the drain-time tracing.
    by_wd: BTreeMap<libc::c_int, ResourceId>,

    /// `wd`s in the "draining" state: `inotify_rm_watch` has been called but the kernel's
    /// `IN_IGNORED` for that wd has not yet arrived in our read buffer. Events on draining wds are
    /// dropped during `drain_ready`; the `IN_IGNORED` consumption reaps the flag. This closes a
    /// wd-reuse race — a subsequent `inotify_add_watch` may return the same wd before userspace
    /// observes the `IN_IGNORED`, and pre-rm events on the old inode would otherwise mis-attribute
    /// to the freshly attached resource.
    draining_wds: BTreeSet<libc::c_int>,

    /// The highest wd the kernel has handed back (`Self::add_watch`). The kernel queues records only
    /// for the wds its adds returned, so a record for an unmapped wd at or below it belongs to a
    /// watch this watcher released or the kernel reaped, and one above it is a routing desync.
    highest_wd: libc::c_int,

    /// Drain buffer for inotify event records. Sized at construction and reused across drains —
    /// `drain_ready` performs no allocation on the hot path.
    read_buf: Vec<u8>,
    /// Per-drain dedup horizon. Cleared at the start of every [`FsWatcher::drain_ready`] call so
    /// the kernel's `IN_MODIFY` + `IN_CLOSE_WRITE` pair (both normalising to
    /// [`FsEvent::ContentChanged`] for the same resource) collapses to one emitted event — including
    /// when the kernel splits the pair across separate `read_inotify` calls within the same
    /// drain-to-empty loop (the dedup horizon spans every batch in one `drain_ready` invocation,
    /// not per batch).
    ///
    /// `Vec` rather than `BTreeSet`: a typical burst yields ~20–50 distinct `(ResourceId, FsEvent)`
    /// pairs, well inside the "linear scan beats logarithmic node-walk" regime — the comparisons
    /// are cache-resident tuple compares. The load-bearing property is [`Vec::clear`]'s
    /// capacity-preserving reset: across the watcher's lifetime, only the first few drains pay any
    /// allocation cost; subsequent calls reuse the stabilised buffer.
    seen: Vec<(ResourceId, FsEvent)>,
}

/// A slot's watch: its watch descriptor; the mask last passed to `inotify_add_watch` (directional
/// flags such as `IN_ONLYDIR` included), which an add through a second link replaces and
/// [`InotifyWatcher::give_mask_back`] restores; and the watched inode's kind, as the stat before
/// its add saw it, which never changes while the entry lives.
#[derive(Debug, Clone, Copy)]
struct InotifyEntry {
    wd: libc::c_int,
    mask: u32,
    kind: ResourceKind,
}

impl InotifyWatcher {
    /// Create a fresh inotify instance. Returns the syscall error on `inotify_init1` failure
    /// (`EMFILE` / `ENFILE` / `ENOMEM` are the only realistic cases — the bin should treat startup
    /// failures as fatal). Mirror of [`crate::kqueue::watcher::KqueueWatcher::new`].
    pub fn new() -> io::Result<Self> {
        let inotify_fd = ffi::inotify_init()?;
        Ok(Self {
            inotify_fd,
            by_resource: SecondaryMap::new(),
            by_wd: BTreeMap::new(),
            draining_wds: BTreeSet::new(),
            highest_wd: 0,
            read_buf: vec![0u8; READ_BUF_BYTES],
            seen: Vec::new(),
        })
    }

    /// Put `r`'s watch on what `path` names. The watch descriptor the add hands back says what the
    /// name holds: the slot's own is the inode the slot watches, kept, its mask replaced; another
    /// slot's is a second link to that slot's inode, refused, with that slot's mask given back; a
    /// new one is placed once its stat is taken, and a watch the slot held on another inode is let
    /// go for it. Where a call fails, the slot keeps the watch it held, and a new one goes.
    fn bind(&mut self, r: ResourceId, path: &Path, events: ClassSet) -> io::Result<WatchOutcome> {
        let file = File::from(ffi::open_o_path(path)?);
        let Some(kind) = EntryStat::from_metadata(&file.metadata()?).map(kind_of) else {
            return Ok(UNWATCHABLE_KIND);
        };
        let mask = compute_install_mask(events, kind);
        let wd = self.add_watch(file.as_fd(), mask)?;
        tracing::debug!(
            ?r,
            ?path,
            ?kind,
            ?events,
            wd,
            mask = format_args!("{mask:#x}"),
            "inotify add"
        );
        match self.by_wd.get(&wd).copied() {
            Some(owner) if owner == r => {
                if let Some(held) = self.by_resource.get_mut(r) {
                    held.mask = mask;
                }
                Ok(EntryStat::from_metadata(&file.metadata()?)
                    .map_or(UNWATCHABLE_KIND, WatchOutcome::Kept))
            }
            Some(other) => {
                self.give_mask_back(other, wd, file.as_fd());
                Ok(WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EEXIST }))
            }
            None => match file.metadata().map(|meta| EntryStat::from_metadata(&meta)) {
                Ok(Some(stat)) => {
                    self.by_wd.insert(wd, r);
                    if let Some(held) = self.by_resource.insert(r, InotifyEntry { wd, mask, kind })
                    {
                        self.release(held.wd);
                    }
                    Ok(WatchOutcome::Placed(stat))
                }
                unplaced => {
                    self.release(wd);
                    unplaced.map(|_| UNWATCHABLE_KIND)
                }
            },
        }
    }

    /// Install or update the kernel's watch on `fd`'s inode: the one way a wd enters the watcher.
    fn add_watch(&mut self, fd: BorrowedFd<'_>, mask: u32) -> io::Result<libc::c_int> {
        let wd = ffi::inotify_add_watch_fd(&self.inotify_fd, fd, mask)?;
        self.highest_wd = self.highest_wd.max(wd);
        Ok(wd)
    }

    /// An add through a second link to the inode `other` watches replaced `other`'s mask with the
    /// asker's (the kernel keeps one watch an inode): give `other` its own back, through `fd`, the
    /// asker's descriptor on that inode. Best effort: where it fails, `other` keeps the asker's mask
    /// until its next bind.
    fn give_mask_back(&mut self, other: ResourceId, wd: libc::c_int, fd: BorrowedFd<'_>) {
        let Some(mask) = self.by_resource.get(other).map(|entry| entry.mask) else {
            tracing::error!(
                ?other,
                wd,
                "a mapped wd's slot holds no entry; its mask stays replaced"
            );
            return;
        };
        if let Err(e) = self.add_watch(fd, mask) {
            tracing::warn!(?other, wd, error = ?e, "inotify mask give-back failed; it keeps the asker's");
        }
    }

    /// Let go of the kernel watch `wd`: it routes nowhere, and its records are dropped until the
    /// kernel's `IN_IGNORED` for it. `EINVAL` means the kernel had reaped it already (its inode was
    /// deleted), its `IN_IGNORED` queued then; anything else is unexpected.
    fn release(&mut self, wd: libc::c_int) {
        self.draining_wds.insert(wd);
        self.by_wd.remove(&wd);
        if let Err(e) = ffi::inotify_rm_watch(&self.inotify_fd, wd)
            && e.raw_os_error() != Some(libc::EINVAL)
        {
            tracing::warn!(wd, error = ?e, "inotify_rm_watch failed (non-EINVAL); kernel-side state may leak");
        }
    }
}

impl FsWatcher for InotifyWatcher {
    fn watch(&mut self, r: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.bind(r, path, events).unwrap_or_else(|e| unbound(&e))
    }

    /// Let go of `r`'s kernel watch ([`InotifyWatcher::release`]). Idempotent on stale ids.
    fn unwatch(&mut self, r: ResourceId) {
        if let Some(entry) = self.by_resource.remove(r) {
            self.release(entry.wd);
            tracing::debug!(?r, wd = entry.wd, "inotify unwatch");
        }
    }

    /// Non-blocking drain-to-empty of the inotify queue. Loops on [`ffi::read_inotify`] (which under
    /// `IN_NONBLOCK` returns `Ok(0)` on an empty queue) until the kernel signals `EAGAIN`, demuxing
    /// each record onto `out`.
    ///
    /// The drain-to-empty loop is the structural enforcement of the edge-triggered contract: with
    /// the inotify fd registered in the reactor's edge-triggered mode, residual records would strand
    /// future events until the next edge transition. The loop terminates only when
    /// [`ffi::read_inotify`] returns `0`, guaranteeing the kernel-side queue is empty.
    ///
    /// **Dedup horizon ([`Self::seen`]).** Cleared at entry, then scanned per emitted record so the
    /// kernel's `IN_MODIFY` + `IN_CLOSE_WRITE` pair (both normalising to [`FsEvent::ContentChanged`]
    /// for the same resource) collapses to one emitted event. The horizon spans every `read_inotify`
    /// call within this `drain_ready` invocation — kernel-split fragments of one logical burst dedup
    /// correctly. First-write wins; the natural FIFO order from the kernel matches the emission
    /// order.
    ///
    /// **Per-record demux.** Each record routes by mask:
    ///
    /// 1. **`IN_Q_OVERFLOW`** — kernel signal that the per-instance event queue overflowed. Lift to
    ///    [`WatcherEvent::Overflow`] with [`OverflowScope::Global`]; the engine reseeds every
    ///    in-scope Profile.
    /// 2. **`IN_IGNORED`** — kernel cleanup signal; the wd is being reaped. Two legitimate paths
    ///    reach here, distinguished by `draining_wds` membership: a watcher-initiated
    ///    `inotify_rm_watch` (the flag is cleared here), or a kernel-side spontaneous reap (the
    ///    watched inode was deleted/unmounted — clear per-resource state so the engine's eventual
    ///    `Unwatch` finds a clean slate).
    /// 3. **Stale event on a draining wd** — pre-rm events on a wd whose `IN_IGNORED` hasn't arrived
    ///    yet. Dropped to close the wd-reuse race with a subsequent `inotify_add_watch`.
    /// 4. **Normal event** — resolve `wd → ResourceId`, normalize via
    ///    [`normalize::mask_to_fs_event`], dedupe via `self.seen`, push as [`WatcherEvent::Fs`]. A
    ///    wd no longer mapped is a watch released or reaped: the kernel can queue a record for it
    ///    after its `IN_IGNORED`, while another task's event on the inode races the removal. Such a
    ///    record is dropped.
    ///
    /// **Errors.** `EINTR` retry lives inside [`ffi::read_inotify`]. Any other syscall error
    /// classifies through [`WatchFailureExt::from_io`] and terminates the drain mid-stream; `out`
    /// may be partially populated on `Err`. The caller treats any `Err` as terminal for the watcher.
    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> Result<usize, WatchFailure> {
        // Reset the dedup horizon. `Vec::clear` preserves capacity, so only the first few drains
        // pay any allocation cost; subsequent calls reuse the stabilised buffer. See [`Self::seen`]
        // for the sizing rationale.
        self.seen.clear();
        let mut total_emitted = 0usize;
        loop {
            let n_bytes = ffi::read_inotify(&self.inotify_fd, &mut self.read_buf)
                .map_err(|e| WatchFailure::from_io(&e))?;
            if n_bytes == 0 {
                // EAGAIN under IN_NONBLOCK ⇒ kernel queue drained; edge-triggered contract satisfied.
                // One log per drain_ready call — per-iteration logging would explode on bursts.
                tracing::trace!(total = total_emitted, "inotify drain complete");
                return Ok(total_emitted);
            }
            for rec in record::parse(&self.read_buf[..n_bytes]) {
                // 1. IN_Q_OVERFLOW: queue-wide kernel-side overflow signal.
                if rec.mask & libc::IN_Q_OVERFLOW != 0 {
                    out.push(WatcherEvent::Overflow { scope: OverflowScope::Global });
                    total_emitted += 1;
                    continue;
                }

                // 2. IN_IGNORED: cleanup signal for this wd.
                if rec.mask & libc::IN_IGNORED != 0 {
                    let was_draining = self.draining_wds.remove(&rec.wd);
                    if !was_draining && let Some(r) = self.by_wd.remove(&rec.wd) {
                        // Spontaneous reap: the kernel destroyed the watch because the watched inode
                        // was deleted/unmounted (the preceding IN_DELETE_SELF / IN_UNMOUNT already
                        // emitted Removed / Revoked to the engine). Clear the entry so a subsequent
                        // `unwatch(r)` from the engine's tear-down sees the stale-id branch and
                        // short-circuits, and so a future kernel-side wd reuse cannot mis-attribute
                        // events through a stale `by_wd[wd]` mapping.
                        self.by_resource.remove(r);
                    }
                    continue;
                }

                // 3. Stale event on a draining wd: the rm_watch was issued but IN_IGNORED hasn't
                //    arrived yet. Pre-rm events on this wd belong to the prior inode; drop. Engine's
                //    reconcile-on-next-probe corrects any state drift.
                if self.draining_wds.contains(&rec.wd) {
                    continue;
                }

                // 4. Normal event. Resolve wd → ResourceId; an unmapped wd is a released or reaped
                //    watch's late record, unless no add ever returned it.
                let Some(&r) = self.by_wd.get(&rec.wd) else {
                    debug_assert!(
                        rec.wd <= self.highest_wd,
                        "inotify event on a wd no add returned ({}); routing-table desync",
                        rec.wd
                    );
                    tracing::trace!(
                        wd = rec.wd,
                        mask = format_args!("{:#x}", rec.mask),
                        "inotify record of a released watch; dropping"
                    );
                    continue;
                };

                // Cached-kind miss falls back to Unknown — consistent with the kqueue branch's
                // defensive routing for events on a resource whose entry was cleared between the
                // kernel's queue-add and our drain (e.g., a spontaneous IN_IGNORED arm earlier in
                // the same batch).
                let kind = self.by_resource.get(r).map_or(ResourceKind::Unknown, |e| e.kind);
                let Some(fs_event) = normalize::mask_to_fs_event(rec.mask, kind) else {
                    // No actionable bit — registration ack with only orientation flags (IN_ISDIR),
                    // or a defensive IN_IGNORED slip the case-2 branch should have caught. Drop
                    // silently; not a routing fault.
                    continue;
                };

                // Per-drain dedup over `(ResourceId, FsEvent)`. First-write wins, so the kernel's
                // `IN_MODIFY` precedes its `IN_CLOSE_WRITE` in the emitted stream — matching the
                // natural FIFO drain order. Linear scan rather than a sorted set; see [`Self::seen`]
                // for the sizing rationale.
                let key = (r, fs_event);
                if self.seen.contains(&key) {
                    continue;
                }
                self.seen.push(key);

                // Stale-event passthrough: `r` may already have been removed from `by_resource`
                // between kernel queue-up and our drain. Emit anyway — engine's
                // `EventOnUnwatchedResource` Diagnostic handles the race.
                out.push(WatcherEvent::Fs { resource: r, event: fs_event });
                total_emitted += 1;
            }
        }
    }
}

impl AsFd for InotifyWatcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inotify_fd.as_fd()
    }
}

/// Compute the kernel-side `inotify_add_watch` mask, including the install-time directional flags.
///
/// Wraps [`translate::class_set_to_mask`] (the pure event-mask translation: identity floor +
/// defensive flags + per-class bits) and ORs `IN_ONLYDIR` for Dir watches. `IN_ONLYDIR` is documented
/// as a directional flag rather than an event bit (per `inotify(7)`); it belongs in the watcher
/// because it lives outside the [`crate::ClassSet`] vocabulary.
///
/// `IN_ONLYDIR` is defense-in-depth under the watcher's `O_PATH | /proc/self/fd/N` install — the fd
/// already binds to a specific inode and the fstat verification has already confirmed Dir-ness —
/// but the kernel-side guard catches any race the userspace chain missed and is free at install time.
#[must_use]
const fn compute_install_mask(events: ClassSet, kind: ResourceKind) -> u32 {
    let mut mask = translate::class_set_to_mask(events, kind);
    if matches!(kind.effective(), ResourceKind::Dir) {
        mask |= libc::IN_ONLYDIR;
    }
    mask
}
