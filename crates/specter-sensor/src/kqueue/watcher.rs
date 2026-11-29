//! `KqueueWatcher` — kqueue-backed `FsWatcher` impl.
//!
//! Single-threaded: one thread owns the `KqueueWatcher` value and drives every `watch` / `unwatch`
//! / `drain_ready` call. The kqueue fd is exposed via [`AsFd`] so a reactor can register it for
//! edge-triggered readiness; `drain_ready` is non-blocking and drains the kqueue to empty on every
//! call (satisfying the edge-triggered contract without caller discipline).
//!
//! A slot's watch is a descriptor on one object, which kqueue follows wherever it goes: a name whose
//! object is replaced keeps its old descriptor until the slot is bound again, so a bind first asks
//! whether the name still holds the object the slot's descriptor is on ([`KqueueWatcher::bind`]).
//!
//! # Drop semantics
//!
//! Default field-order drop:
//! - `by_resource` drops every [`KqueueEntry`] — the contained [`File`] closes and the kernel removes
//!   its vnode registration on close.
//! - `kq` ([`OwnedFd`]) closes, kernel-reaping any remaining queued events.

use crate::kqueue::{ffi, normalize, translate};
use crate::{
    FsWatcher, UNWATCHABLE_KIND, WatchFailure, WatchFailureExt, WatcherEvent, kind_of, unbound,
};
use slotmap::{Key, KeyData, SecondaryMap};
use specter_core::{ClassSet, EntryStat, FsIdentity, ResourceId, ResourceKind, WatchOutcome};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

/// Maximum events drained per `kevent` syscall. Excess sit in the kernel queue until the next
/// iteration of the drain-to-empty loop inside `drain_ready`. 64 mirrors notify-rs and is well above
/// the per-iteration burst the engine produces.
const EVENT_BATCH: usize = 64;

#[derive(Debug)]
pub struct KqueueWatcher {
    /// `ResourceId → KqueueEntry`: the slot's descriptor and what it is registered for.
    by_resource: SecondaryMap<ResourceId, KqueueEntry>,
    /// The kqueue fd. Exposed through [`AsFd`] so a reactor can register it for edge-triggered
    /// readiness; drop closes the fd and kernel-reaps any queued events.
    kq: OwnedFd,
}

/// A slot's watch: the descriptor the kernel's vnode registration hangs off (closing it removes the
/// registration), the fflags last passed to `EV_ADD`, and the object's kind and identity as the stat
/// that followed its registration saw them. The descriptor is bound to that object, so neither can
/// go stale while the entry lives.
#[derive(Debug)]
struct KqueueEntry {
    file: File,
    fflags: u32,
    kind: ResourceKind,
    id: FsIdentity,
}

impl KqueueWatcher {
    /// Create a fresh kqueue. Returns the syscall error on `kqueue()` failure (`EMFILE`, `ENOMEM`
    /// are the only cases — the bin should treat startup failures as fatal).
    pub fn new() -> io::Result<Self> {
        let kq = ffi::kqueue_new()?;
        Ok(Self { by_resource: SecondaryMap::new(), kq })
    }

    /// Put `r`'s watch on what `path` names. Where the slot holds a descriptor, the name is looked
    /// at first: on the object the descriptor is on, the watch is kept, and registered again only
    /// where its fflags moved. Otherwise the name's object is opened and registered, and a descriptor
    /// the slot held is let go for it. Where a call fails, the slot keeps the watch it held, and a
    /// new descriptor closes.
    fn bind(&mut self, r: ResourceId, path: &Path, events: ClassSet) -> io::Result<WatchOutcome> {
        if let Some(held) = self.by_resource.get_mut(r)
            && FsIdentity::from_metadata(&std::fs::symlink_metadata(path)?) == held.id
        {
            let fflags = translate::class_set_to_fflags(events, held.kind);
            if fflags != held.fflags {
                ffi::register_vnode(&self.kq, held.file.as_fd(), r.data().as_ffi(), fflags)?;
                held.fflags = fflags;
            }
            return Ok(EntryStat::from_metadata(&held.file.metadata()?)
                .map_or(UNWATCHABLE_KIND, WatchOutcome::Kept));
        }
        let file = File::from(ffi::open_for_watch(path)?);
        // The open is non-blocking, so a FIFO it reaches does not wait for a writer; closing it here
        // keeps the daemon no reader of it.
        let Some(kind) = EntryStat::from_metadata(&file.metadata()?).map(kind_of) else {
            return Ok(UNWATCHABLE_KIND);
        };
        let fflags = translate::class_set_to_fflags(events, kind);
        ffi::register_vnode(&self.kq, file.as_fd(), r.data().as_ffi(), fflags)?;
        let Some(stat) = EntryStat::from_metadata(&file.metadata()?) else {
            return Ok(UNWATCHABLE_KIND);
        };
        tracing::debug!(
            ?r,
            ?path,
            ?kind,
            ?events,
            fflags = format_args!("{fflags:#x}"),
            "kqueue watch"
        );
        self.by_resource.insert(r, KqueueEntry { file, fflags, kind, id: stat.fs_id() });
        Ok(WatchOutcome::Placed(stat))
    }
}

impl FsWatcher for KqueueWatcher {
    fn watch(&mut self, r: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.bind(r, path, events).unwrap_or_else(|e| unbound(&e))
    }

    fn unwatch(&mut self, r: ResourceId) {
        // Dropping the entry closes its descriptor, and the kernel removes the vnode registration
        // as it closes. Idempotent on stale ids.
        let removed = self.by_resource.remove(r).is_some();
        tracing::debug!(?r, removed, "kqueue unwatch");
    }

    /// Non-blocking drain-to-empty of the kqueue queue. Loops on `ffi::kevent_drain` (zero
    /// `timespec`) until the kernel returns `0`, normalising each event to [`WatcherEvent::Fs`] in
    /// the process. kqueue never emits [`WatcherEvent::Overflow`] — `EV_CLEAR` coalesces but never
    /// silently drops; overflow is an inotify-only concept.
    ///
    /// The drain-to-empty loop is the structural enforcement of the edge-triggered contract: with
    /// the kqueue fd registered in the reactor's edge-triggered mode, residual records would strand
    /// future events until the next edge transition. Excess events past `EVENT_BATCH` sit in the
    /// kernel queue across loop iterations; the loop terminates only when the kernel returns `0`,
    /// guaranteeing the queue is empty.
    ///
    /// `EINTR` retry lives inside `ffi::kevent_drain`. Any other syscall error classifies through
    /// [`WatchFailureExt::from_io`] and terminates the drain mid-stream; `out` may be partially
    /// populated on `Err`.
    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> Result<usize, WatchFailure> {
        let mut events = [ffi::Kevent::zeroed(); EVENT_BATCH];
        let mut total_emitted = 0usize;
        loop {
            let n =
                ffi::kevent_drain(&self.kq, &mut events).map_err(|e| WatchFailure::from_io(&e))?;
            if n == 0 {
                // Kernel queue drained; edge-triggered contract satisfied. One log per drain_ready
                // call — per-iteration logging would explode on bursts.
                tracing::trace!(total = total_emitted, "kqueue drain complete");
                return Ok(total_emitted);
            }
            for ev in &events[..n] {
                let raw = ev.udata();
                if raw == 0 {
                    tracing::trace!(?ev, "kevent with zero udata; dropped");
                    continue;
                }
                let r = ResourceId::from(KeyData::from_ffi(raw));
                // Kind cache miss is possible if the resource was unwatched between the kernel's
                // queue-add and our drain; default to `Unknown` and let `normalize` apply its
                // defensive map.
                let kind = self.by_resource.get(r).map_or(ResourceKind::Unknown, |e| e.kind);
                let Some(fs_event) = normalize::kevent_to_fs_event(ev.flags(), ev.fflags(), kind)
                else {
                    continue;
                };
                // Stale-event passthrough: `r` may already have been removed from `by_resource`
                // between kernel queue-up and our drain. Emit anyway — engine's
                // `EventOnUnwatchedResource` Diagnostic handles the race.
                out.push(WatcherEvent::Fs { resource: r, event: fs_event });
                total_emitted += 1;
            }
        }
    }
}

impl AsFd for KqueueWatcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.kq.as_fd()
    }
}
