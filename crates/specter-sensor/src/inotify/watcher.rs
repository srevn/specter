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
//! - `watches`, `read_buf`, `seen` — heap drops; no syscalls. The per-resource bookkeeping has no
//!   kernel obligation of its own — closing the `inotify_fd` is the sole deregister signal for every
//!   wd on it.
//!
//! # A slot's watch
//!
//! inotify watches an inode: one kernel watch an inode on this instance, whatever names it has, its
//! descriptor the same for every add of that inode. A bind opens the name's object by `O_PATH` —
//! which opens nothing: no FIFO's reader, no device's driver — and adds the watch through that
//! descriptor, so the watch descriptor the kernel hands back is the bind's test
//! ([`InotifyWatcher::bind`]). One slot's add can so reach the watch of another: a second link to
//! that slot's inode, or the inode moved from that slot's name to its own, which the watch then
//! follows, the slot it leaves told so at the next drain.

use crate::bind::{self, Kind};
use crate::inotify::watches::{InotifyEntry, Watches};
use crate::inotify::{ffi, normalize, record, translate};
use crate::{FsWatcher, WatchFailure, WatchFailureExt, WatcherEvent};
use specter_core::{ClassSet, Departure, FsEvent, OverflowScope, ResourceId, WatchOutcome};
use std::convert::identity;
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

/// What a bind answers where its name is a second link to an inode another slot watches: the kernel
/// keeps one watch an inode, so the name cannot hold one of its own.
const SECOND_LINK: WatchOutcome =
    WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EEXIST });

#[derive(Debug)]
pub struct InotifyWatcher {
    /// Single inotify fd for all watches. Owned exclusively by the watcher; close ⇒ kernel
    /// auto-removes every per-watch descriptor (per `inotify(7)`). Exposed through [`AsFd`] so a
    /// reactor can register it for edge-triggered readiness; drop closes the fd and kernel-reaps
    /// every queued event.
    inotify_fd: OwnedFd,

    watches: Watches,

    /// Drain buffer for inotify event records. Sized at construction and reused across drains —
    /// `drain_ready` performs no allocation on the hot path.
    read_buf: Vec<u8>,
    /// Per-drain dedup horizon. Cleared at the start of every [`FsWatcher::drain_ready`] call so
    /// the kernel's `IN_MODIFY` + `IN_CLOSE_WRITE` pair (both normalising to a `content` change for
    /// the same resource) collapses to one emitted event — including when the kernel splits the pair
    /// across separate `read_inotify` calls within the same drain-to-empty loop (the dedup horizon
    /// spans every batch in one `drain_ready` invocation, not per batch).
    ///
    /// `Vec` rather than `BTreeSet`: a typical burst yields ~20–50 distinct `(ResourceId, FsEvent)`
    /// pairs, well inside the "linear scan beats logarithmic node-walk" regime — the comparisons
    /// are cache-resident tuple compares. The load-bearing property is [`Vec::clear`]'s
    /// capacity-preserving reset: across the watcher's lifetime, only the first few drains pay any
    /// allocation cost; subsequent calls reuse the stabilised buffer.
    seen: Vec<(ResourceId, FsEvent)>,
}

impl InotifyWatcher {
    /// Create a fresh inotify instance. Returns the syscall error on `inotify_init1` failure
    /// (`EMFILE` / `ENFILE` / `ENOMEM` are the only realistic cases — the bin should treat startup
    /// failures as fatal). Mirror of [`crate::kqueue::watcher::KqueueWatcher::new`].
    pub fn new() -> io::Result<Self> {
        let inotify_fd = ffi::inotify_init()?;
        Ok(Self {
            inotify_fd,
            watches: Watches::default(),
            read_buf: vec![0u8; READ_BUF_BYTES],
            seen: Vec::new(),
        })
    }

    /// Put `r`'s watch on what `path` names. The watch descriptor the add hands back says what the
    /// name holds: the slot's own is the inode the slot watches, kept, its mask replaced; another
    /// slot's is that slot's inode, taken over where that slot's name no longer holds it, and
    /// otherwise a second link to it, refused, with that slot's mask given back; a new one is placed
    /// where the name still holds its inode once the add stands ([`bind::placed`]). A watch placed
    /// lets go of the one the slot held on another inode. Where the bind places no watch, the slot
    /// keeps the watch it held, and a new one goes.
    fn bind(
        &mut self, r: ResourceId, path: &Arc<Path>, events: ClassSet,
    ) -> Result<WatchOutcome, WatchOutcome> {
        let file = File::from(ffi::open_o_path(path).map_err(|e| bind::unbound(&e))?);
        let kind = Kind::of(bind::stat(&file)?.0);
        let mask = compute_install_mask(events, kind);
        let wd = self.add_watch(file.as_fd(), mask).map_err(|e| bind::failed(&e))?;
        tracing::debug!(
            ?r,
            ?path,
            ?kind,
            ?events,
            wd,
            mask = format_args!("{mask:#x}"),
            "inotify add"
        );
        let stat = match self.watches.owner(wd) {
            Some(owner) if owner == r => {
                if let Some(held) = self.watches.get_mut(r) {
                    held.mask = mask;
                }
                return bind::stat(&file).map(|(stat, _)| WatchOutcome::Kept(stat));
            }
            // That watch stood before this name was resolved: it reports every move of the inode
            // since, so the takeover needs no look at the name once more.
            Some(other) if self.watches.get(other).is_some_and(left) => bind::stat(&file)?.0,
            Some(other) => {
                self.give_mask_back(other, wd, file.as_fd());
                return Err(SECOND_LINK);
            }
            None => match bind::placed(&file, path, kind) {
                Ok((stat, _)) => stat,
                Err(unplaced) => {
                    self.watches.unroute(wd);
                    self.release(wd);
                    return Err(unplaced);
                }
            },
        };
        let entry = InotifyEntry { wd, mask, kind, path: Arc::clone(path), id: stat.fs_id() };
        if let Some(held) = self.watches.place(r, entry) {
            self.release(held);
        }
        Ok(WatchOutcome::Placed(stat))
    }

    /// Install or update the kernel's watch on `fd`'s inode: the one way a wd enters the watcher.
    fn add_watch(&mut self, fd: BorrowedFd<'_>, mask: u32) -> io::Result<libc::c_int> {
        let wd = ffi::inotify_add_watch_fd(&self.inotify_fd, fd, mask)?;
        self.watches.added(wd);
        Ok(wd)
    }

    /// An add through a second link to the inode `other` watches replaced `other`'s mask with the
    /// asker's (the kernel keeps one watch an inode): give `other` its own back, through `fd`, the
    /// asker's descriptor on that inode. Best effort: where it fails, `other` keeps the asker's mask
    /// until its next bind.
    fn give_mask_back(&mut self, other: ResourceId, wd: libc::c_int, fd: BorrowedFd<'_>) {
        let Some(mask) = self.watches.get(other).map(|entry| entry.mask) else {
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

    /// Have the kernel remove the watch `wd`, which routes nowhere already. `EINVAL` means the kernel
    /// had reaped it (its inode was deleted), its `IN_IGNORED` queued then; anything else is
    /// unexpected.
    fn release(&self, wd: libc::c_int) {
        if let Err(e) = ffi::inotify_rm_watch(&self.inotify_fd, wd)
            && e.raw_os_error() != Some(libc::EINVAL)
        {
            tracing::warn!(wd, error = ?e, "inotify_rm_watch failed (non-EINVAL); kernel-side state may leak");
        }
    }
}

impl FsWatcher for InotifyWatcher {
    fn watch(&mut self, r: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.bind(r, path, events).unwrap_or_else(identity)
    }

    /// Let go of `r`'s kernel watch ([`InotifyWatcher::release`]). Idempotent on stale ids.
    fn unwatch(&mut self, r: ResourceId) {
        if let Some(wd) = self.watches.remove(r) {
            self.release(wd);
            tracing::debug!(?r, wd, "inotify unwatch");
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
    /// kernel's `IN_MODIFY` + `IN_CLOSE_WRITE` pair (both normalising to a `content` change for the
    /// same resource) collapses to one emitted event. The horizon spans every `read_inotify` call
    /// within this `drain_ready` invocation — kernel-split fragments of one logical burst dedup
    /// correctly. First-write wins; the natural FIFO order from the kernel matches the emission
    /// order.
    ///
    /// **Per-record demux.** An `IN_Q_OVERFLOW` — the per-instance event queue overflowed — lifts
    /// to [`WatcherEvent::Overflow`] with [`OverflowScope::Global`], and the engine reseeds every
    /// in-scope Profile. Any other record is routed to its slot ([`Watches::route`]), normalized
    /// via [`normalize::mask_to_fs_event`], deduped via `self.seen` and pushed as
    /// [`WatcherEvent::Fs`]. A slot whose watch another took is told its departure before them
    /// ([`Watches::place`]).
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
        for resource in self.watches.take_owed() {
            out.push(WatcherEvent::Fs { resource, event: FsEvent::Gone(Departure::Renamed) });
            total_emitted += 1;
        }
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
                if rec.mask & libc::IN_Q_OVERFLOW != 0 {
                    out.push(WatcherEvent::Overflow { scope: OverflowScope::Global });
                    total_emitted += 1;
                    continue;
                }
                let Some((r, kind)) = self.watches.route(rec.wd, rec.mask) else {
                    continue;
                };
                // No actionable bit — a record with only orientation flags (`IN_ISDIR`).
                let Some(fs_event) = normalize::mask_to_fs_event(rec.mask, kind) else {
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
                out.push(WatcherEvent::Fs { resource: r, event: fs_event });
                total_emitted += 1;
            }
        }
    }
}

/// Whether the inode `entry` watches has left the slot's name: a look there finds nothing, or another
/// object. A look that fails says neither.
fn left(entry: &InotifyEntry) -> bool {
    matches!(bind::names(&entry.path, entry.id), Ok(false))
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
const fn compute_install_mask(events: ClassSet, kind: Kind) -> u32 {
    let mut mask = translate::class_set_to_mask(events, kind);
    if matches!(kind, Kind::Dir) {
        mask |= libc::IN_ONLYDIR;
    }
    mask
}
