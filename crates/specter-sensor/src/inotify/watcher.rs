//! `InotifyWatcher` — inotify-backed `Watcher` and `FsWatcher` impl.
//!
//! Single-threaded: one thread owns the [`InotifyWatcher`] value and drives every [`Watcher::watch`]
//! / [`Watcher::unwatch`] / [`Watcher::look`] / [`FsWatcher::drain_ready`] call. The inotify fd is
//! exposed via [`AsFd`] so a reactor can register it for edge-triggered readiness; `drain_ready`
//! waits for no record, and reads all that was queued as it was called, the edge-triggered contract's
//! part of it.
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
//! descriptor the same for every add of that inode. So each slot whose name holds the inode hears
//! by that one descriptor: a record is noted under each, and each is told what its own classes hear,
//! by a look at its own name. A slot told that the inode was removed from its name hears no more,
//! while the inode's other names' slots hear on.
//!
//! A bind looks at the name before it opens anything, and the look tells whether the slot's watch
//! is on the object the name holds ([`InotifyWatcher::bind`]). A watch that stands there is kept as
//! it is, for it wants neither a descriptor nor leave to read, and an add wants both. Where one is
//! wanted, the object is opened by `O_PATH` — which opens nothing: no FIFO's reader, no device's
//! driver — and the watch added through that descriptor.

use crate::bind::{self, PressureWarning, WatchKind};
use crate::held::{NoteSet, WatchedObject};
use crate::inotify::watches::{InotifyEntry, Watches};
use crate::inotify::{ffi, normalize, record, translate};
use crate::{FsWatcher, WatchCount, Watcher, WatcherEvent, uninterrupted};
use libc::{IN_ATTRIB, IN_MOVE_SELF, IN_Q_OVERFLOW};
use specter_core::{ClassSet, Departure, FsEvent, LookOutcome, ResourceId, WatchOutcome};
use std::collections::BTreeSet;
use std::convert::identity;
use std::ffi::OsStr;
use std::fs::Metadata;
use std::io;
use std::mem;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Read buffer size in bytes. Per `inotify(7)`, the per-event minimum is `sizeof(struct
/// inotify_event) + NAME_MAX + 1` ≈ 273 bytes; 16 KiB takes a typical event burst in one `read()`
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

    watches: Watches,
    pressure_warning: PressureWarning,
    /// When the queue was last read.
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

    /// Put `resource`'s watch on what `path` names, looked at first: nothing but a regular file or
    /// a directory is opened. Where the slot's watch is on the object the look finds, and the kernel
    /// is known to hear all `events` ask for by it, the look alone keeps it ([`Watches::standing`]).
    /// Otherwise the object is opened and added, and the slot hears by the descriptor the add hands
    /// back, beside whatever slots do already: its own still, or another, the watch it held on
    /// another inode let go. Either stands where the name still holds the object once the add does
    /// ([`bind::placed`]). Where the bind places no watch, the slot keeps the one it held
    /// ([`WatchOutcome`]), and a descriptor no slot hears by goes.
    ///
    /// A limit: an unlink under way as the watch is placed, its name going after that look, is told
    /// by nothing where another name or a holder keeps the file: some 3 in 10,000 of files unlinked
    /// under asks that never pause. Waited out at each new watch ([`wait_out_unlinks`]), it would
    /// make one two thirds dearer.
    fn bind(
        &mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet,
    ) -> Result<WatchOutcome, WatchOutcome> {
        let found = bind::found(path);
        // After the look, and whatever it found. The look tells an inode by its number, which a file
        // system hands on once the inode is gone. But the kernel holds a watched inode, and queues
        // the word that it took the watch down before it lets the inode go (`fs/notify/mark.c
        // fsnotify_destroy_marks`): so a watch this read leaves in the table stood as the look was
        // taken, and the number is its inode's still. Read before the look, the queue would say
        // nothing of the instant between.
        //
        // And before the add, with nothing let go of between the two. The kernel hands a descriptor
        // out again once its counter wraps: no record of the watch it was is left here to be read
        // as the next one's.
        //
        // An overflow ends the reads, and both proofs with them ([`Self::read_ahead`]): a watch is
        // known to stand then by an add made since alone, and what that leaves wrong is asked for
        // again, as every watch is, once the drain has told the overflow.
        self.read_ahead().map_err(|e| bind::failed(&e))?;
        let found = found?;
        let mask = translate::class_set_to_mask(events, WatchKind::from_stat(found));
        if let Some(held) = self.watches.standing(resource, found.fs_id(), mask) {
            held.set_events(events);
            return Ok(WatchOutcome::Kept(found));
        }
        let file = bind::open(path, libc::O_PATH)?;
        let opened = bind::opened(&file)?;
        let kind = WatchKind::from_stat(opened);
        let mask = translate::class_set_to_mask(events, kind);
        let wd = ffi::inotify_add_watch_fd(&self.inotify_fd, file.as_fd(), mask)
            .map_err(|e| bind::failed(&e))?;
        self.watches.note_add(wd, mask);
        tracing::debug!(
            r = %resource,
            ?path,
            ?kind,
            ?events,
            wd,
            mask = format_args!("{mask:#x}"),
            "inotify add"
        );
        let (stat, metadata) =
            bind::placed(path, opened.fs_id()).inspect_err(|_| self.release_unheard(wd))?;
        // By the descriptor, never by the number: the inode the slot watched may have gone since
        // the read, and handed its number to this one.
        if let Some(held) = self.watches.held_by(resource, wd) {
            held.set_events(events);
            return Ok(WatchOutcome::Kept(stat));
        }
        self.let_go(resource);
        let held = WatchedObject::new(Arc::clone(path), stat, &metadata, events);
        self.watches.place(resource, wd, held);
        Ok(WatchOutcome::Placed(stat))
    }

    /// Let go of the watch `resource` holds, where it holds one, and of its descriptor where no other
    /// slot hears by it.
    fn let_go(&mut self, resource: ResourceId) {
        if let Some(wd) = self.watches.remove(resource) {
            tracing::debug!(r = %resource, wd, "inotify unwatch");
            self.release_unheard(wd);
        }
    }

    /// Have the kernel remove the watch `wd` where no slot hears by it. `EINVAL` means the kernel
    /// had reaped it (its inode was deleted), its `IN_IGNORED` queued then; anything else is
    /// unexpected.
    fn release_unheard(&mut self, wd: libc::c_int) {
        if self.watches.drop_unheard(wd)
            && let Err(error) = ffi::inotify_rm_watch(&self.inotify_fd, wd)
            && error.raw_os_error() != Some(libc::EINVAL)
        {
            tracing::warn!(
                wd,
                ?error,
                "inotify_rm_watch failed (non-EINVAL); kernel-side state may leak"
            );
        }
    }

    /// Read the queue where its pace has passed since it was last read, so that a run of calls longer
    /// than the queue's fill time loses no record: the let-gos of a large watch, which queue an
    /// `IN_IGNORED` each, or the looks of many watches down their paths; a bind reads it each time.
    /// A read that fails leaves the rest of the queue to the next drain, which meets the failure
    /// again and reports it.
    fn read_when_due(&mut self) {
        if self.read_at.elapsed() >= Self::PACE
            && let Err(error) = self.read_ahead()
        {
            tracing::debug!(?error, "inotify read inside a call failed; the drain reads again");
        }
    }

    /// Read the queue for a call between two drains ([`Self::read_queue`]): what it takes waits for
    /// the next one.
    ///
    /// It reads nothing once one of them has read an overflow. The drain tells it, and on that word
    /// the engine asks for each watch again and reads each tree afresh, so what is queued since is
    /// owed to nobody. And beside writers that fill the queue about as fast as it is read, each call
    /// would read what came during the one before, and a commit that asks for a large tree hold the
    /// daemon's one thread for seconds.
    fn read_ahead(&mut self) -> io::Result<()> {
        if self.overflowed {
            return Ok(());
        }
        self.read_queue().map(drop)
    }

    /// Read what the queue holds as it is called, each record noted under its watch's slots
    /// ([`Watches::gather`]) and counted for the next drain, and hand back how many bytes that was.
    /// No further: the kernel merges no records of two files, so writers that never pause refill
    /// the queue as it is read, and a read to its end might never come back. An error stops the read.
    fn read_queue(&mut self) -> io::Result<usize> {
        let queued = ffi::queued_bytes(&self.inotify_fd)?;
        let mut left = queued;
        while left > 0 {
            let filled = ffi::read_inotify(&self.inotify_fd, &mut self.read_buf)?;
            if filled == 0 {
                break;
            }
            left = left.saturating_sub(filled);
            for record in record::parse(&self.read_buf[..filled]) {
                self.read += 1;
                if record.mask & IN_Q_OVERFLOW != 0 {
                    self.overflowed = true;
                    self.watches.note_overflow();
                } else {
                    self.watches.gather(record.wd, record.mask);
                }
            }
        }
        self.read_at = Instant::now();
        Ok(queued)
    }
}

impl Watcher for InotifyWatcher {
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        let outcome = self.bind(resource, path, events).unwrap_or_else(identity);
        self.pressure_warning.note(&outcome);
        bind::note_vanished(resource, path, &outcome);
        outcome
    }

    /// Let go of `resource`'s watch (`InotifyWatcher::let_go`). Idempotent on stale ids.
    fn unwatch(&mut self, resource: ResourceId) {
        self.read_when_due();
        self.let_go(resource);
    }

    fn look(&mut self, path: &Path) -> LookOutcome {
        self.read_when_due();
        bind::look(path)
    }
}

impl FsWatcher for InotifyWatcher {
    /// inotify queues a record a change, merging one only into an equal record just before it
    /// (`fs/notify/inotify/inotify_fsnotify.c inotify_merge`), and drops what comes past
    /// `max_queued_events`, 16384 by default: two writers that never pause fill that in some five
    /// milliseconds, and read once a millisecond, never do. An ask reads the queue itself
    /// (`InotifyWatcher::bind`), and a let-go or a look does where a pace has passed since its last
    /// read (`InotifyWatcher::read_when_due`), so no run of them leaves it unread for longer, until
    /// one has read that it overflowed (`InotifyWatcher::read_ahead`).
    const PACE: Duration = Duration::from_millis(1);

    /// The records a read inside a call took off the queue wait for a drain, with none left there
    /// to wake a poll for them.
    fn owes(&self) -> bool {
        self.read > 0
    }

    fn count(&self) -> WatchCount {
        WatchCount { held: self.watches.len(), share: None }
    }

    /// Reads the queue (`InotifyWatcher::read_queue`), then makes one event a slot of every record
    /// read since the last drain, inside a call too. An `IN_Q_OVERFLOW` — the per-instance event
    /// queue overflowed — lifts to one [`WatcherEvent::Overflow`], after the drain's other events:
    /// the engine reseeds every watch, and a reseed's whole read covers what they said.
    ///
    /// It reads on for as long as each read finds less than the one before. The drain gains on the
    /// writers then, and leaves the queue empty for what comes until the next one. Where it does
    /// not, they fill the queue faster than any read empties it: reading on would hold the daemon's
    /// one thread for as long as they write, and the queue overflow all the same.
    ///
    /// **Errors.** `EINTR` retry lives inside `ffi::read_inotify`. Any other syscall error terminates
    /// the drain before it judges a record. The caller treats any `Err` as terminal for the watcher.
    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> io::Result<usize> {
        let mut last = usize::MAX;
        while let queued @ 1.. = self.read_queue()?
            && queued < last
        {
            last = queued;
        }
        let before = out.len();
        let mut waited = BTreeSet::new();
        for (resource, mask) in self.watches.take_notes() {
            // Read off the mask before the slot's watch: where the kernel removed that, the read of
            // its `IN_IGNORED` took it from the slot.
            let event = match normalize::departure(mask) {
                Some(departure) => Some(FsEvent::Gone(departure)),
                None => {
                    let entry = self.watches.get_mut(resource);
                    debug_assert!(
                        entry.is_some(),
                        "an inotify record for {resource:?}, which holds no watch"
                    );
                    entry.and_then(|entry| entry.event(mask, &mut waited))
                }
            };
            if event.is_some_and(FsEvent::ends_watch) {
                self.let_go(resource);
            }
            out.extend(event.map(|event| WatcherEvent::Fs { resource, event }));
        }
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
    /// of its inode, where none is a departure by itself. A file is looked at by its name
    /// ([`Self::look`]): the stat its records are judged against, and the test of the name. An
    /// attribute record is the file's removal where the look finds another object at its name, or
    /// none — the record a name unlinked while another link or a holder keeps the inode raises alone.
    /// A move-self is the inode's departure where the look does not find it there, a look that fails
    /// keeping the record's word; where the name still holds it, another of its names was moved,
    /// and the record is a link note. A file whose name holds it no more, and that drew neither,
    /// left it before and is still written: its records are judged as though everything moved. A
    /// directory is looked at only at a move-self.
    ///
    /// A file renamed and then removed drew both records, and so did one renamed and given another
    /// mode: no record tells the two apart, and a watch kept for the second would go on telling of
    /// the first. So either reads as a removal, as does the attribute record of a file renamed away
    /// before.
    fn event(&mut self, mask: u32, waited: &mut BTreeSet<PathBuf>) -> Option<FsEvent> {
        let moved = mask & IN_MOVE_SELF != 0;
        let notes = normalize::note_set(mask);
        let look = match self.held.watch_kind() {
            WatchKind::File => Some(self.look(waited)),
            WatchKind::Dir => moved.then(|| self.held.named()),
        };
        let (notes, look) = match look {
            Some(Ok(Some(metadata))) => {
                (if moved { notes | NoteSet::LINK } else { notes }, Some(metadata))
            }
            Some(Ok(None)) if mask & IN_ATTRIB != 0 => {
                return Some(FsEvent::Gone(Departure::Removed));
            }
            Some(Ok(None) | Err(_)) if moved => return Some(FsEvent::Gone(Departure::Renamed)),
            _ => (notes, None),
        };
        FsEvent::changed(self.held.classes(notes, || look))
    }

    /// The look at a watched file's name, past any unlink of it that has said so.
    ///
    /// An unlink raises its file's attribute record before the name goes (`fs/namei.c vfs_unlink`),
    /// and the thread that record wakes can run before the rest of the call does: on one processor,
    /// under a kernel that preempts, it mostly will. It finds the file there still, and where another
    /// name or a holder keeps the file no record says the rest. So a look that finds a link gone
    /// ([`WatchedObject::has_lost_link`]) is taken again once no such unlink is under way. A count
    /// of none would tell the last name's removal by itself, and too soon: on that word the engine
    /// looks at the name and asks for it, and would have the file it finds there watched again.
    ///
    /// One wait a directory a drain, `waited` holding where: the drain read its records before it
    /// judged the first, so past the wait no name there is going by one of them. Files whose other
    /// names went elsewhere ask for one by the thousand.
    ///
    /// Not at each attribute record: the lock waited for is other programs' too, and a copy onto a
    /// share whose server has stopped would stop the daemon with it. A limit: a name let go beside
    /// another made since the last look, which a program that renames a file by a link does, leaves
    /// the count as it was and is not waited for.
    fn look(&self, waited: &mut BTreeSet<PathBuf>) -> io::Result<Option<Metadata>> {
        let found = self.held.named();
        if let Ok(Some(metadata)) = &found
            && self.held.has_lost_link(metadata)
            && let Some(dir) = self.held.path().parent()
            && !waited.contains(dir)
        {
            wait_out_unlinks(dir);
            waited.insert(dir.to_path_buf());
            return self.held.named();
        }
        found
    }
}

/// Wait until no unlink that has said so is under way in `dir`.
///
/// One holds the directory's lock until its name has gone (`fs/namei.c filename_unlinkat`), and a
/// lookup that no cached name answers takes that lock in its turn (`lookup_slow`). A name longer
/// than any file system takes is cached by none, and its lookup wants no more than a look at a name
/// there does: neither a descriptor nor leave to read the directory.
///
/// So whatever holds the lock, or queued for it before, is waited for, and no signal ends the wait:
/// a microsecond where the directory is still, some milliseconds behind sixteen programs that make
/// and remove entries there without a pause, and behind one that waits for its file system's server
/// as long as that takes.
fn wait_out_unlinks(dir: &Path) {
    let overlong = dir.join(OsStr::from_bytes(&[b'-'; OVERLONG]));
    let _ = uninterrupted(|| std::fs::symlink_metadata(&overlong));
}

/// The length of a name longer than file systems take: most take 255 bytes, ZFS 1023. FUSE takes
/// 1024, or any where its server takes requests that large, and that server is asked then.
const OVERLONG: usize = 1025;

impl AsFd for InotifyWatcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inotify_fd.as_fd()
    }
}
