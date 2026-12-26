//! `KqueueWatcher` — kqueue-backed `Watcher` and `FsWatcher` impl.
//!
//! Single-threaded: one thread owns the `KqueueWatcher` value and drives every `watch` / `unwatch`
//! / `look` / `drain_ready` call. The kqueue fd is exposed via [`AsFd`] so a reactor can register
//! it for edge-triggered readiness; `drain_ready` is non-blocking and drains the kqueue to empty on
//! every call (satisfying the edge-triggered contract without caller discipline).
//!
//! A slot's watch is a descriptor on one object, which kqueue follows wherever it goes: a slot whose
//! object is renamed away holds its descriptor until it is let go of or bound to another. So a bind
//! looks at the name before it opens anything, and the look tells whether the slot's descriptor is
//! on the object the name holds ([`KqueueWatcher::bind`]).
//!
//! # Drop semantics
//!
//! Default field-order drop:
//! - `by_resource` drops every [`KqueueEntry`] — the contained [`File`] closes and the kernel removes
//!   its vnode registration on close.
//! - `kqueue` ([`OwnedFd`]) closes, kernel-reaping any remaining queued events.

use crate::bind::{self, PressureWarning, WatchKind};
use crate::held::{NoteSet, Notes, WatchedObject};
use crate::kqueue::{ffi, normalize, translate};
use crate::{FsWatcher, WatchCount, WatchFailure, Watcher, WatcherEvent, uninterrupted};
use slotmap::{Key, KeyData, SecondaryMap};
use specter_core::{ClassSet, Departure, FsEvent, LookOutcome, ResourceId, WatchOutcome};
use std::convert::identity;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Maximum events drained per `kevent` syscall. Excess sit in the kernel queue until the next
/// iteration of the drain-to-empty loop inside `drain_ready`. 64 mirrors notify-rs and is well above
/// the per-iteration burst the engine produces.
const EVENT_BATCH: usize = 64;

/// The flags a bind opens what it watches by. macOS's `O_EVTONLY` asks for event notifications alone,
/// and holds up no unmount of the volume (xnu `bsd/vfs/vfs_subr.c vflush`); FreeBSD has none, and
/// opens to read, which does, as its `O_PATH` would. `O_NONBLOCK`, for a FIFO made at the name in
/// the instant after the look: the open would otherwise wait for a writer, on the thread every watch
/// is asked on.
#[cfg(target_os = "macos")]
const OPEN_FLAGS: libc::c_int = libc::O_EVTONLY | libc::O_NONBLOCK;
#[cfg(target_os = "freebsd")]
const OPEN_FLAGS: libc::c_int = libc::O_NONBLOCK;

/// What a bind answers where it would open a descriptor past its watcher's share: no call failed,
/// so the `errno` is the one the kernel gives at its own limit.
const PAST_ITS_SHARE: WatchOutcome =
    WatchOutcome::Failed(WatchFailure::Pressure { errno: libc::EMFILE });

#[derive(Debug)]
pub struct KqueueWatcher {
    /// `ResourceId → KqueueEntry`: the slot's descriptor and what its watch holds.
    by_resource: SecondaryMap<ResourceId, KqueueEntry>,
    /// The descriptors the slots may hold. A rebind opens the name's new object before it lets the
    /// old one go, so the watcher holds one past it for that moment.
    share: usize,
    pressure_warning: PressureWarning,
    notes: Notes,
    /// The kqueue fd. Exposed through [`AsFd`] so a reactor can register it for edge-triggered
    /// readiness; drop closes the fd and kernel-reaps any queued events.
    kqueue: OwnedFd,
}

/// A slot's watch: the descriptor the kernel's vnode registration hangs off (closing it removes the
/// registration), and what the watch holds of the object the descriptor is bound to, whose identity
/// so never goes stale while the entry lives. It is registered for the flags its held classes
/// translate to.
///
/// A volume that goes takes the object from under the descriptor, and the entry goes as that is told
/// ([`FsEvent::ends_watch`]): kept, it would be taken for the watch on a mount point whose volume
/// came back under its own identity, and each ask there would fail with `EBADF`.
#[derive(Debug)]
struct KqueueEntry {
    file: File,
    held: WatchedObject,
}

impl KqueueWatcher {
    /// Create a fresh kqueue for a watcher whose slots hold no more than `share` descriptors. Returns
    /// the syscall error on `kqueue()` failure (`EMFILE`, `ENOMEM` are the only cases — the bin
    /// should treat startup failures as fatal).
    pub fn new(share: usize) -> io::Result<Self> {
        let kqueue = ffi::kqueue_new()?;
        Ok(Self {
            by_resource: SecondaryMap::new(),
            share,
            pressure_warning: PressureWarning::new(),
            notes: Notes::default(),
            kqueue,
        })
    }

    /// Put `resource`'s watch on what `path` names, looked at first: nothing but a regular file or
    /// a directory is opened. Where the slot's descriptor is on the object the look finds, the watch
    /// is kept for `events`, and registered again only where their fflags moved. Otherwise the name's
    /// object is opened and registered, and the descriptor the slot held is let go for it where the
    /// name still holds that object once the registration stands ([`bind::placed`]) — but a slot
    /// that holds none is refused unopened where the watcher holds its share. Where the bind places
    /// no watch, the slot keeps the one it held ([`WatchOutcome`]), and a new descriptor closes.
    fn bind(
        &mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet,
    ) -> Result<WatchOutcome, WatchOutcome> {
        let found = bind::found(path)?;
        if let Some(KqueueEntry { file, held }) = self.by_resource.get_mut(resource)
            && held.id() == found.fs_id()
        {
            let kind = held.watch_kind();
            let fflags = translate::class_set_to_fflags(events, kind);
            if fflags != translate::class_set_to_fflags(held.events(), kind) {
                register(&self.kqueue, file.as_fd(), resource, fflags)?;
            }
            held.set_events(events);
            // After the registration, which reports nothing of what moved before it.
            return bind::opened(file).map(WatchOutcome::Kept);
        }
        if !self.by_resource.contains_key(resource) && self.by_resource.len() >= self.share {
            return Err(PAST_ITS_SHARE);
        }
        let file = bind::open(path, OPEN_FLAGS)?;
        let opened = bind::opened(&file)?;
        let kind = WatchKind::from_stat(opened);
        let fflags = translate::class_set_to_fflags(events, kind);
        register(&self.kqueue, file.as_fd(), resource, fflags)?;
        let (stat, metadata) = bind::placed(path, opened.fs_id())?;
        tracing::debug!(
            r = %resource,
            ?path,
            ?kind,
            ?events,
            fflags = format_args!("{fflags:#x}"),
            "kqueue watch"
        );
        let held = WatchedObject::new(Arc::clone(path), stat, &metadata, events);
        self.by_resource.insert(resource, KqueueEntry { file, held });
        Ok(WatchOutcome::Placed(stat))
    }
}

impl KqueueEntry {
    /// What the notes a drain read for this watch, carrying `fflags` between them, say of its object.
    /// A revoke is its departure. So is a delete or a rename where one look at the watch's name does
    /// not find the object there, a look that fails keeping the note's word; where the name still
    /// holds it, the note was another link's — one of its other names unlinked or renamed — and is
    /// a link note, judged against that look's stat. A directory has one name, so the look finds
    /// one at home only after it was renamed away and back: its listing is read again. Any other
    /// note is judged against the descriptor's stat.
    ///
    /// A delete is noted for any link of the file, so one renamed away reads as removed once another
    /// of its names goes.
    fn event(&mut self, fflags: u32) -> Option<FsEvent> {
        let notes = normalize::note_set(fflags);
        let (notes, look) = match normalize::departure(fflags) {
            None => (notes, None),
            Some(Departure::Revoked) => return Some(FsEvent::Gone(Departure::Revoked)),
            Some(departure) => match self.held.named() {
                Ok(Some(metadata)) => (notes | NoteSet::LINK, Some(metadata)),
                Ok(None) | Err(_) => return Some(FsEvent::Gone(departure)),
            },
        };
        let classes = self
            .held
            .classes(notes, || look.or_else(|| uninterrupted(|| self.file.metadata()).ok()));
        FsEvent::changed(classes)
    }
}

/// Register `fd` on `kqueue` for `fflags`, its notes carrying `resource`.
fn register(
    kqueue: &OwnedFd, fd: BorrowedFd<'_>, resource: ResourceId, fflags: u32,
) -> Result<(), WatchOutcome> {
    ffi::register_vnode(kqueue, fd, resource.data().as_ffi(), fflags).map_err(|e| bind::failed(&e))
}

impl Watcher for KqueueWatcher {
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        let outcome = self.bind(resource, path, events).unwrap_or_else(identity);
        self.pressure_warning.note(&outcome);
        bind::note_vanished(resource, path, &outcome);
        outcome
    }

    fn unwatch(&mut self, resource: ResourceId) {
        // Dropping the entry closes its descriptor, and the kernel removes the vnode registration
        // as it closes. Idempotent on stale ids.
        let removed = self.by_resource.remove(resource).is_some();
        tracing::debug!(r = %resource, removed, "kqueue unwatch");
    }

    fn look(&mut self, path: &Path) -> LookOutcome {
        bind::look(path)
    }
}

impl FsWatcher for KqueueWatcher {
    /// A watch's note gathers what fires while it waits (xnu `bsd/vfs/vfs_vnops.c filt_vnode_common`,
    /// FreeBSD `sys/kern/vfs_subr.c filt_vfsvnode`), so a queue left unread grows by no note: the
    /// pace is what a run may be late by, an eighth of the default `settle`.
    const PACE: Duration = Duration::from_millis(25);

    /// No call but the drain reads the queue: every note there announces itself.
    fn owes(&self) -> bool {
        false
    }

    fn count(&self) -> WatchCount {
        WatchCount { held: self.by_resource.len(), share: Some(self.share) }
    }

    /// Reads with `ffi::kevent_drain` (zero `timespec`) until a call returns fewer notes than it
    /// had room for: the queue held no more when the kernel answered, and a note queued after it
    /// makes the kqueue readable again. xnu wakes the kqueue's readers when a note lands in its empty
    /// queue, and queues once more, as the call ends, a note that fired while the call read it
    /// (`bsd/kern/kern_event.c knote_enqueue`, `kqfile_end_processing`); FreeBSD wakes them at every
    /// note it queues (`sys/kern/kern_event.c knote_enqueue`). Read on until a call returned none,
    /// a drain would chase a file written as fast as it reads, its note queued again at every call.
    ///
    /// Notes past a full call wait for the next, so one drain can read several notes of one watch:
    /// they are gathered by watch. kqueue never emits [`WatcherEvent::Overflow`] — `EV_CLEAR`
    /// coalesces but never silently drops.
    ///
    /// `EINTR` retry lives inside `ffi::kevent_drain`. Any other syscall error terminates the drain
    /// before it makes an event.
    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> io::Result<usize> {
        let mut kevents = [ffi::Kevent::zeroed(); EVENT_BATCH];
        let mut read = 0;
        loop {
            let filled = ffi::kevent_drain(&self.kqueue, &mut kevents)?;
            read += filled;
            for kevent in &kevents[..filled] {
                match kevent.udata() {
                    0 => tracing::trace!(?kevent, "kevent with zero udata; dropped"),
                    udata => {
                        self.notes
                            .gather(ResourceId::from(KeyData::from_ffi(udata)), kevent.fflags());
                    }
                }
            }
            if filled < kevents.len() {
                break;
            }
        }
        let before = out.len();
        for (resource, fflags) in self.notes.take() {
            // Closing a descriptor removes the notes queued on it, so a note's slot holds the
            // descriptor that raised it.
            let entry = self.by_resource.get_mut(resource);
            debug_assert!(
                entry.is_some(),
                "a kqueue note for {resource:?}, which holds no descriptor"
            );
            let event = entry.and_then(|entry| entry.event(fflags));
            if event.is_some_and(FsEvent::ends_watch) {
                self.unwatch(resource);
            }
            out.extend(event.map(|event| WatcherEvent::Fs { resource, event }));
        }
        let total = out.len() - before;
        if total > 0 {
            tracing::trace!(total, "kqueue drain complete");
        }
        Ok(read)
    }
}

impl AsFd for KqueueWatcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.kqueue.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::OPEN_FLAGS;
    use crate::bind;
    use crate::testkit::kernel::make_fifo;
    use std::time::Duration;

    /// A FIFO with no writer opens at once: one made at a name in the instant after a bind looked
    /// at it cannot hold the thread every watch is asked on.
    #[test]
    fn a_fifo_with_no_writer_opens_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo).expect("mkfifo");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(bind::open(&fifo, OPEN_FLAGS).map(drop));
        });
        let opened = rx.recv_timeout(Duration::from_secs(5)).expect("the open returns at once");
        assert!(opened.is_ok(), "{opened:?}");
    }
}
