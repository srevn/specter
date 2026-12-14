//! `InotifyWatcher` — inotify-backed `Watcher` and `FsWatcher` impl.
//!
//! Single-threaded: one thread owns the [`InotifyWatcher`] value and drives every [`Watcher::watch`]
//! / [`Watcher::unwatch`] / [`Watcher::look`] / [`FsWatcher::drain_ready`] call. The inotify fd is
//! exposed via [`AsFd`] so a reactor can register it for edge-triggered readiness; `drain_ready` is
//! non-blocking and drains the inotify queue to empty on every call (satisfying the edge-triggered
//! contract without caller discipline).
//!
//! # Drop semantics
//!
//! Default field-order drop:
//! - `inotify_fd` ([`OwnedFd`]) drops first → the kernel reaps every per-watch descriptor on this
//!   instance (per `inotify(7)`) and queues the corresponding `IN_IGNORED` records on a stream no
//!   consumer reads (benign).
//! - `watches`, `read_buf` — heap drops; no syscalls. The per-resource bookkeeping has no kernel
//!   obligation of its own — closing the `inotify_fd` is the sole deregister signal for every wd on
//!   it.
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

use crate::bind::{self, PressureWarning, WatchKind};
use crate::held::{NoteSet, WatchedObject};
use crate::inotify::watches::{InotifyEntry, Watches};
use crate::inotify::{ffi, normalize, record, translate};
use crate::{FsWatcher, WatchCount, WatchFailure, Watcher, WatcherEvent};
use libc::{IN_ATTRIB, IN_MOVE_SELF, IN_Q_OVERFLOW};
use specter_core::{ClassSet, Departure, FsEvent, LookOutcome, ResourceId, WatchOutcome};
use std::convert::identity;
use std::fs::File;
use std::io;
use std::mem;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Read buffer size in bytes. Per `inotify(7)`, the per-event minimum is `sizeof(struct
/// inotify_event) + NAME_MAX + 1` ≈ 273 bytes; 16 KiB takes a typical event burst in one `read()`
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
    pressure_warning: PressureWarning,
    /// When a read last left the queue empty.
    read_at: Instant,
    /// How many records the reads since the last drain took off the queue: the drain's count.
    read: usize,
    /// Whether one of those records was an `IN_Q_OVERFLOW`, which the drain tells.
    overflowed: bool,

    /// Read buffer for inotify event records. Sized at construction and reused across reads — a read
    /// performs no allocation on the hot path.
    read_buf: Vec<u8>,
}

impl InotifyWatcher {
    /// Create a fresh inotify instance. Returns the syscall error on `inotify_init1` failure
    /// (`EMFILE` / `ENFILE` / `ENOMEM` are the only realistic cases — the bin should treat startup
    /// failures as fatal). A watch holds no descriptor, so the watcher keeps to no share: the
    /// kernel's own limit (`max_user_watches`) refuses a watch past it with `ENOSPC`.
    pub fn new() -> io::Result<Self> {
        let inotify_fd = ffi::inotify_init()?;
        Ok(Self {
            inotify_fd,
            watches: Watches::default(),
            pressure_warning: PressureWarning::new(),
            read_at: Instant::now(),
            read: 0,
            overflowed: false,
            read_buf: vec![0u8; READ_BUF_BYTES],
        })
    }

    /// Put `resource`'s watch on what `path` names. The watch descriptor the add hands back says
    /// what the name holds: the slot's own is the inode the slot watches, kept for `events`; another
    /// slot's is that slot's inode, taken over where that slot's name no longer holds it, and
    /// otherwise a second link to it, refused, with that slot's mask given back; a new one is placed
    /// where the name still holds its inode once the add stands ([`bind::placed`]). A watch placed
    /// lets go of the one the slot held on another inode. Where the bind places no watch, the slot
    /// keeps the watch it held, and a new one goes.
    fn bind(
        &mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet,
    ) -> Result<WatchOutcome, WatchOutcome> {
        let file = File::from(ffi::open_o_path(path).map_err(|e| bind::unbound(&e))?);
        let kind = WatchKind::from_stat(bind::stat(&file)?.0);
        let mask = install_mask(events, kind);
        let wd = self.add_watch(file.as_fd(), mask).map_err(|e| bind::failed(&e))?;
        tracing::debug!(
            r = %resource,
            ?path,
            ?kind,
            ?events,
            wd,
            mask = format_args!("{mask:#x}"),
            "inotify add"
        );
        let (stat, metadata) = match self.watches.owner(wd) {
            Some(owner) if owner == resource => {
                if let Some(entry) = self.watches.get_mut(resource) {
                    entry.held.set_events(events);
                }
                return bind::stat(&file).map(|(stat, _)| WatchOutcome::Kept(stat));
            }
            // That watch stood before this name was resolved: it reports every move of the inode
            // since, so the takeover needs no look at the name once more.
            Some(other) if self.watches.get(other).is_some_and(is_departed) => bind::stat(&file)?,
            Some(other) => {
                self.give_mask_back(other, wd, file.as_fd());
                return Err(SECOND_LINK);
            }
            None => match bind::placed(&file, path, kind) {
                Ok(found) => found,
                Err(unplaced) => {
                    self.watches.unroute(wd);
                    self.release(wd);
                    return Err(unplaced);
                }
            },
        };
        let entry = InotifyEntry {
            wd,
            held: WatchedObject::new(Arc::clone(path), stat, &metadata, events),
        };
        if let Some(displaced) = self.watches.place(resource, entry) {
            self.release(displaced);
        }
        Ok(WatchOutcome::Placed(stat))
    }

    /// Install or update the kernel's watch on `fd`'s inode: the one way a wd enters the watcher.
    fn add_watch(&mut self, fd: BorrowedFd<'_>, mask: u32) -> io::Result<libc::c_int> {
        let wd = ffi::inotify_add_watch_fd(&self.inotify_fd, fd, mask)?;
        self.watches.note_wd(wd);
        Ok(wd)
    }

    /// An add through a second link to the inode `other` watches replaced `other`'s mask with the
    /// asker's (the kernel keeps one watch an inode): give `other` its own back, through `fd`, the
    /// asker's descriptor on that inode. Best effort: where it fails, `other` keeps the asker's mask
    /// until its next bind.
    fn give_mask_back(&mut self, other: ResourceId, wd: libc::c_int, fd: BorrowedFd<'_>) {
        let Some(mask) = self
            .watches
            .get(other)
            .map(|entry| install_mask(entry.held.events(), entry.held.watch_kind()))
        else {
            tracing::error!(
                %other,
                wd,
                "a mapped wd's slot holds no entry; its mask stays replaced"
            );
            return;
        };
        if let Err(error) = self.add_watch(fd, mask) {
            tracing::warn!(
                %other,
                wd,
                ?error,
                "inotify mask give-back failed; it keeps the asker's"
            );
        }
    }

    /// Have the kernel remove the watch `wd`, which routes nowhere already. `EINVAL` means the kernel
    /// had reaped it (its inode was deleted), its `IN_IGNORED` queued then; anything else is
    /// unexpected.
    fn release(&self, wd: libc::c_int) {
        if let Err(error) = ffi::inotify_rm_watch(&self.inotify_fd, wd)
            && error.raw_os_error() != Some(libc::EINVAL)
        {
            tracing::warn!(
                wd,
                ?error,
                "inotify_rm_watch failed (non-EINVAL); kernel-side state may leak"
            );
        }
    }

    /// Read the queue where its pace has passed since a read last left it empty, so that a run of
    /// calls longer than the queue's fill time loses no record: a reseed's thousands of binds, or
    /// the let-gos of a large watch, which queue an `IN_IGNORED` each. What the read takes waits
    /// for the next drain. A read that fails leaves the rest of the queue to that drain, which meets
    /// the failure again and reports it.
    fn read_when_due(&mut self) {
        if self.read_at.elapsed() >= Self::PACE
            && let Err(error) = self.read_queue()
        {
            tracing::debug!(?error, "inotify read inside a call failed; the drain reads again");
        }
    }

    /// Read the queue to empty, each record noted under its watch's slot ([`Watches::gather`]) and
    /// counted for the next drain. Loops on [`ffi::read_inotify`] (which under `IN_NONBLOCK` returns
    /// `Ok(0)` on an empty queue) until the kernel signals `EAGAIN`: the kernel merges no records
    /// of two files, so one read can take thousands of one watch's. `EINTR` is retried inside the
    /// FFI helper; any other error stops the read.
    fn read_queue(&mut self) -> io::Result<()> {
        loop {
            let filled = ffi::read_inotify(&self.inotify_fd, &mut self.read_buf)?;
            if filled == 0 {
                break;
            }
            for record in record::parse(&self.read_buf[..filled]) {
                self.read += 1;
                if record.mask & IN_Q_OVERFLOW != 0 {
                    self.overflowed = true;
                } else {
                    self.watches.gather(record.wd, record.mask);
                }
            }
        }
        self.read_at = Instant::now();
        Ok(())
    }
}

impl Watcher for InotifyWatcher {
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.read_when_due();
        let outcome = self.bind(resource, path, events).unwrap_or_else(identity);
        self.pressure_warning.note(&outcome);
        bind::note_vanished(resource, path, &outcome);
        outcome
    }

    /// Let go of `resource`'s kernel watch (`InotifyWatcher::release`). Idempotent on stale ids.
    fn unwatch(&mut self, resource: ResourceId) {
        self.read_when_due();
        if let Some(wd) = self.watches.remove(resource) {
            self.release(wd);
            tracing::debug!(r = %resource, wd, "inotify unwatch");
        }
    }

    fn look(&mut self, path: &Path) -> LookOutcome {
        self.read_when_due();
        bind::look(path)
    }
}

impl FsWatcher for InotifyWatcher {
    /// inotify queues a record a change, merging one only into an equal record just before it
    /// (`fs/notify/inotify/inotify_fsnotify.c inotify_merge`), and drops what comes past
    /// `max_queued_events`, 16384 by default: two writers that never pause fill that in a dozen
    /// milliseconds, and read once a millisecond, never do. A watch, a let-go or a look reads the
    /// queue itself where a pace has passed since its last read (`InotifyWatcher::read_when_due`),
    /// so no run of them leaves it unread for longer.
    const PACE: Duration = Duration::from_millis(1);

    /// A slot whose watch another took is owed its departure (`Watches::place`), and the records a
    /// read inside a call took off the queue wait for a drain, with no record left to wake a poll
    /// for them.
    fn owes(&self) -> bool {
        self.watches.owes() || self.read > 0
    }

    fn count(&self) -> WatchCount {
        WatchCount { held: self.watches.len(), share: None }
    }

    /// Reads the queue to empty (`InotifyWatcher::read_queue`), then makes one event a slot of every
    /// record read since the last drain, inside a call too. A slot whose watch another took is told
    /// its departure first (`Watches::place`). An `IN_Q_OVERFLOW` — the per-instance event queue
    /// overflowed — lifts to one [`WatcherEvent::Overflow`], after the drain's other events: the
    /// engine reseeds every Profile, and a reseed's whole read covers what they said.
    ///
    /// **Errors.** `EINTR` retry lives inside `ffi::read_inotify`. Any other syscall error terminates
    /// the drain before it judges a record. The caller treats any `Err` as terminal for the watcher.
    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> io::Result<usize> {
        let before = out.len();
        out.extend(self.watches.take_owed().map(|resource| WatcherEvent::Fs {
            resource,
            event: FsEvent::Gone(Departure::Renamed),
        }));
        self.read_queue()?;
        self.watches.take_notes(|resource, mask, entry| {
            // Read off the mask before the slot's watch: the `IN_IGNORED` that follows a delete-self
            // or an unmount took the watch from its slot as a read took it.
            let event = match normalize::departure(mask) {
                Some(departure) => Some(FsEvent::Gone(departure)),
                None => {
                    debug_assert!(
                        entry.is_some(),
                        "an inotify record for {resource:?}, which holds no watch"
                    );
                    entry.and_then(|entry| entry.event(mask))
                }
            };
            out.extend(event.map(|event| WatcherEvent::Fs { resource, event }));
        });
        if mem::take(&mut self.overflowed) {
            out.push(WatcherEvent::Overflow);
        }
        let total = out.len() - before;
        if total > 0 {
            tracing::trace!(total, "inotify drain complete");
        }
        Ok(mem::take(&mut self.read))
    }
}

impl InotifyEntry {
    /// What the records read for this watch since the last drain, carrying `mask` between them, say
    /// of its inode, where none is its unmount or its delete-self. A file is looked at by its name:
    /// the drain's one stat of it, and the test of the name. A move-self is the inode's departure
    /// where the look does not find it there, a look that fails keeping the record's word; where
    /// the name still holds it, another of its names was moved, and the record is a link note. An
    /// attribute record is the file's departure where the look finds another object at its name, or
    /// none — the record a name unlinked while another link or a holder keeps the inode raises alone.
    /// A file whose name holds it no more, and that drew neither, left it before and is still
    /// written: its records are judged as though everything moved. A directory is looked at only at
    /// a move-self.
    fn event(&mut self, mask: u32) -> Option<FsEvent> {
        let moved = mask & IN_MOVE_SELF != 0;
        let notes = normalize::note_set(mask);
        let look = match self.held.watch_kind() {
            WatchKind::File => Some(self.held.named()),
            WatchKind::Dir => moved.then(|| self.held.named()),
        };
        let (notes, look) = match look {
            Some(Ok(Some(metadata))) => {
                (if moved { notes | NoteSet::LINK } else { notes }, Some(metadata))
            }
            Some(Ok(None)) if moved => return Some(FsEvent::Gone(Departure::Renamed)),
            Some(Ok(None)) if mask & IN_ATTRIB != 0 => {
                return Some(FsEvent::Gone(Departure::Removed));
            }
            Some(Err(_)) if moved => return Some(FsEvent::Gone(Departure::Renamed)),
            _ => (notes, None),
        };
        FsEvent::changed(self.held.classes(notes, || look))
    }
}

/// Whether the inode `entry` watches has left the slot's name: a look there finds nothing, or another
/// object. A look that fails says neither.
fn is_departed(entry: &InotifyEntry) -> bool {
    matches!(entry.held.named(), Ok(None))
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
/// because it lives outside the [`ClassSet`] vocabulary.
///
/// `IN_ONLYDIR` is defense-in-depth under the watcher's `O_PATH | /proc/self/fd/N` install — the fd
/// already binds to a specific inode and the fstat verification has already confirmed Dir-ness —
/// but the kernel-side guard catches any race the userspace chain missed and is free at install time.
#[must_use]
const fn install_mask(events: ClassSet, kind: WatchKind) -> u32 {
    let mut mask = translate::class_set_to_mask(events, kind);
    if matches!(kind, WatchKind::Dir) {
        mask |= libc::IN_ONLYDIR;
    }
    mask
}
