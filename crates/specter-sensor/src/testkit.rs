//! Test fixtures: pure-Rust mocks of the watcher and the prober, the engine's end a real prober
//! answers on, and what a test asks of the disk ([`ModeGuard`]) and of the kernel ([`kernel`]).
//!
//! The mock watcher holds the watches it installed; tests inject events for `drain_ready` to deliver
//! synchronously. It owns a `UnixStream::pair()` readiness substrate: every `inject` /
//! `inject_overflow` writes one byte to the write side, and each byte wakes a reactor registered on
//! the read side (the `AsFd` surface); `drain_ready` reads the substrate to empty before draining
//! the queued events.
//!
//! The mocks hold no FFI, no kqueue and no platform gates — they compile on every Unix target (Linux
//! CI, macOS dev, FreeBSD prod). Production builds opt out via the `testkit` Cargo feature.

pub mod kernel;

use crate::{
    FsWatcher, Prober, ProberResponseSender, SendError, WatchCount, WatchFailure, Watcher,
    WatcherEvent, uninterrupted,
};
use crossbeam::channel::Sender;
use slotmap::SecondaryMap;
use specter_core::{
    ClassSet, DirMetadata, EntryKind, EntryStat, FsEvent, FsIdentity, LookOutcome, ProbeRequest,
    ProbeResponse, ResourceId, WatchId, WatchOutcome,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// A path's mode, set for a test: dropped, the guard gives the path's owner `rwx` back, so that a
/// `TempDir` can remove a directory closed below it even where an assert fails first.
#[derive(Debug)]
#[must_use = "the mode stands until this drops"]
pub struct ModeGuard(PathBuf);

impl ModeGuard {
    /// Set `path`'s mode.
    ///
    /// # Panics
    ///
    /// Where the kernel refuses it: the path is not there, or is another user's.
    pub fn set(path: &Path, mode: u32) -> Self {
        fs::set_permissions(path, Permissions::from_mode(mode)).expect("the path takes its mode");
        Self(path.to_owned())
    }
}

impl Drop for ModeGuard {
    fn drop(&mut self) {
        // A path removed meanwhile has no mode to give back.
        let _ = fs::set_permissions(&self.0, Permissions::from_mode(0o755));
    }
}

/// The stat a bind answers with at a path no test served: a directory at the zero identity, stamped
/// the epoch, the root metadata [`dir_snapshot`](specter_core::testkit::dir_snapshot) and
/// [`dir_snapshot_nested`](specter_core::testkit::dir_snapshot_nested) list under.
///
/// A view holding that root, an anchor seeded with such a listing or an entry `covered` by one, reads
/// it as read; any other reads another object, so a test whose binds meet entries its fixtures read
/// serves their stats ([`MockFsWatcher::serve`]). A slot bound there is a directory's to the engine,
/// which routes an event stepped at it as one.
pub const UNSERVED_STAT: EntryStat =
    EntryStat::Dir(DirMetadata::synthetic(SystemTime::UNIX_EPOCH, FsIdentity::synthetic(0, 0)));

/// Live record of a watch the mock holds. One entry per resource a `watch()` kept or placed; cleared
/// on `unwatch()`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct MockEntry {
    pub path: PathBuf,
    pub events: ClassSet,
}

#[derive(Debug)]
pub struct MockFsWatcher {
    /// The watches the mock holds: `r ∈ installed` ⇔ a `watch(r)` kept or placed one and no
    /// `unwatch(r)` has cleared it since — an answer that keeps or places nothing leaves the slot
    /// as it was, as a watcher's does. A test mints the ids it watches: the map holds nothing at
    /// the null `ResourceId::default()`, which `watch` still answers placed.
    pub installed: SecondaryMap<ResourceId, MockEntry>,
    /// Per-resource events queued for delivery on the next `drain_ready` call. Drained into
    /// [`WatcherEvent::Fs`] before an overflow, in the order [`FsWatcher::drain_ready`] states.
    pub queued_events: Vec<(ResourceId, FsEvent)>,
    /// Whether the queue overflowed since the last `drain_ready` call ([`Self::inject_overflow`]),
    /// as the inotify watcher holds it: the drain tells it once, after the per-resource events.
    overflowed: bool,
    /// Events the mock owes, as a backend owes those of the records a call read off its queue: handed
    /// over first at the next `drain_ready`, announced by no readiness byte ([`Self::owe`]).
    owed: Vec<(ResourceId, FsEvent)>,
    /// Set by [`Self::answer_next_watch`]: what the next `watch()` calls answer, in turn, each
    /// consumed by the call it answers.
    answers: VecDeque<WatchOutcome>,
    /// Set by [`Self::fail_next_drain`]: what the next `drain_ready` fails with, consumed by it.
    drain_failure: Option<io::Error>,
    /// What a bind stats at a path, as a test serves it ([`Self::serve`]); [`UNSERVED_STAT`]
    /// elsewhere.
    stats: BTreeMap<PathBuf, EntryStat>,
    /// Read side of the readiness substrate, set non-blocking. A reactor registering [`AsFd::as_fd`]
    /// sees this fd; it becomes readable when `inject` / `inject_overflow` has written to `write_fd`
    /// and `drain_ready` has not yet drained it.
    read_fd: UnixStream,
    /// Write side of the readiness substrate. Bumped one byte per `inject` / `inject_overflow` to
    /// drive a readability edge on `read_fd`. Set non-blocking so a runaway test doesn't deadlock
    /// the writer on a full socket buffer; at test scale (single-digit bytes between drains, socket
    /// buffer ≥ 4 KiB) the path is unreachable.
    write_fd: UnixStream,
}

impl MockFsWatcher {
    /// Construct a fresh mock. Allocates a `socketpair(AF_UNIX, SOCK_STREAM)` for the readiness
    /// substrate; panics on any syscall failure — testkit code is test-only, and an unrecoverable
    /// kernel error here is properly fatal.
    #[must_use]
    pub fn new() -> Self {
        let (read_fd, write_fd) =
            UnixStream::pair().expect("MockFsWatcher: socketpair must succeed in tests");
        read_fd.set_nonblocking(true).expect("MockFsWatcher: O_NONBLOCK on read side");
        write_fd.set_nonblocking(true).expect("MockFsWatcher: O_NONBLOCK on write side");
        Self {
            installed: SecondaryMap::new(),
            queued_events: Vec::new(),
            overflowed: false,
            owed: Vec::new(),
            answers: VecDeque::new(),
            drain_failure: None,
            stats: BTreeMap::new(),
            read_fd,
            write_fd,
        }
    }

    /// Queue a per-resource event for delivery on the next `drain_ready` call. The queue drains
    /// entirely on drain — caller is responsible for re-injecting between successive drains. Bumps
    /// the readiness substrate, which wakes a reactor on [`AsFd::as_fd`].
    pub fn inject(&mut self, resource: ResourceId, event: FsEvent) {
        self.queued_events.push((resource, event));
        self.bump_fd();
    }

    /// Overflow the queue: the next `drain_ready` call tells it once, as [`WatcherEvent::Overflow`]
    /// after any queued per-resource events, however many overflows came before it. Bumps the
    /// readiness substrate, which wakes a reactor on [`AsFd::as_fd`].
    pub fn inject_overflow(&mut self) {
        self.overflowed = true;
        self.bump_fd();
    }

    /// Owe `event` at `resource`: the next `drain_ready` hands it over first, and no readiness byte
    /// announces it.
    pub fn owe(&mut self, resource: ResourceId, event: FsEvent) {
        self.owed.push((resource, event));
    }

    /// Have the next `watch` call no answer is set for yet answer `outcome`, holding the slot only
    /// where it keeps or places a watch.
    pub fn answer_next_watch(&mut self, outcome: WatchOutcome) {
        self.answers.push_back(outcome);
    }

    /// Have the next `watch` call no answer is set for yet fail with `failure`, the slot keeping
    /// what it held.
    pub fn fail_next_watch(&mut self, failure: WatchFailure) {
        self.answer_next_watch(WatchOutcome::Failed(failure));
    }

    /// Have the next `drain_ready` fail with `error` and read nothing: the substrate's bytes, what
    /// is owed and what is queued are left to the drain after.
    pub fn fail_next_drain(&mut self, error: io::Error) {
        self.drain_failure = Some(error);
    }

    /// Serve `stat` as what a bind at `path` finds there.
    pub fn serve(&mut self, path: impl Into<PathBuf>, stat: EntryStat) {
        self.stats.insert(path.into(), stat);
    }

    /// Write one byte to `write_fd` to drive a readability edge on `read_fd`. Best-effort: a
    /// saturated socket buffer would surface as `WouldBlock`, but at test scale (single-digit bytes
    /// between drains, socket buffer ≥ 4 KiB) the path is unreachable. Failure is silently ignored
    /// — the test would then never see a readiness edge and watchdog out, which is the right failure
    /// mode.
    fn bump_fd(&self) {
        let _ = (&self.write_fd).write(&[0x01]);
    }
}

impl Default for MockFsWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Watcher for MockFsWatcher {
    /// A slot the mock holds is kept, any other placed, each with the stat served for its path; an
    /// answer a test set for this call overrides it.
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        let stat = self.stats.get(path.as_ref()).copied().unwrap_or(UNSERVED_STAT);
        let outcome = self.answers.pop_front().unwrap_or_else(|| {
            if self.installed.contains_key(resource) {
                WatchOutcome::Kept(stat)
            } else {
                WatchOutcome::Placed(stat)
            }
        });
        if let WatchOutcome::Kept(_) | WatchOutcome::Placed(_) = outcome {
            self.installed.insert(resource, MockEntry { path: path.to_path_buf(), events });
        }
        outcome
    }

    fn unwatch(&mut self, resource: ResourceId) {
        self.installed.remove(resource);
    }

    /// The kind of the stat a bind at `path` finds: a directory where no test served one.
    fn look(&mut self, path: &Path) -> LookOutcome {
        LookOutcome::Found(match self.stats.get(path).copied().unwrap_or(UNSERVED_STAT) {
            EntryStat::File { .. } => EntryKind::File,
            EntryStat::Dir(_) => EntryKind::Dir,
        })
    }
}

impl FsWatcher for MockFsWatcher {
    /// Read at every record: a reactor steps each injection as it comes ([`PacedMockFsWatcher`] paces
    /// one).
    const PACE: Duration = Duration::ZERO;

    fn owes(&self) -> bool {
        !self.owed.is_empty()
    }

    fn count(&self) -> WatchCount {
        WatchCount { held: self.installed.len(), share: None }
    }

    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> io::Result<usize> {
        if let Some(error) = self.drain_failure.take() {
            return Err(error);
        }
        // 1. Drain the readiness substrate to empty, so it stays bounded and `bump_fd` finds room.
        //    A byte left unread holds back no wake: a socket wakes its reader's reactor at each send,
        //    whatever it holds unread (xnu `bsd/kern/uipc_socket2.c` and FreeBSD
        //    `sys/kern/uipc_sockbuf.c` `sowakeup`, Linux `net/unix/af_unix.c` `unix_stream_sendmsg`
        //    into `fs/eventpoll.c` `ep_poll_callback`). The drain ends at EAGAIN under O_NONBLOCK,
        //    the substrate empty; at `Ok(0)`, socket EOF, which cannot come while `self` owns
        //    `write_fd`; and at any other error, which the mock swallows, the queued-events path
        //    below delivering still.
        let mut sink = [0u8; 64];
        while uninterrupted(|| (&self.read_fd).read(&mut sink)).is_ok_and(|count| count > 0) {}
        // 2. Hand over what the mock owes, then the queued events and the overflow, a record each.
        let owed = std::mem::take(&mut self.owed);
        out.extend(owed.into_iter().map(|(resource, event)| WatcherEvent::Fs { resource, event }));
        let events = std::mem::take(&mut self.queued_events);
        let overflowed = std::mem::take(&mut self.overflowed);
        let read = events.len() + usize::from(overflowed);
        out.extend(
            events.into_iter().map(|(resource, event)| WatcherEvent::Fs { resource, event }),
        );
        out.extend(overflowed.then_some(WatcherEvent::Overflow));
        Ok(read)
    }
}

impl AsFd for MockFsWatcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.read_fd.as_fd()
    }
}

/// [`MockFsWatcher`], paced: its [`FsWatcher::PACE`] is long enough that the records a test injects
/// back to back fall within one pace.
#[derive(Debug, Default)]
pub struct PacedMockFsWatcher(pub MockFsWatcher);

impl Watcher for PacedMockFsWatcher {
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.0.watch(resource, path, events)
    }

    fn unwatch(&mut self, resource: ResourceId) {
        self.0.unwatch(resource);
    }

    fn look(&mut self, path: &Path) -> LookOutcome {
        self.0.look(path)
    }
}

impl FsWatcher for PacedMockFsWatcher {
    const PACE: Duration = Duration::from_millis(100);

    fn owes(&self) -> bool {
        self.0.owes()
    }

    fn count(&self) -> WatchCount {
        self.0.count()
    }

    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> io::Result<usize> {
        self.0.drain_ready(out)
    }
}

impl AsFd for PacedMockFsWatcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Pure-Rust [`Prober`] test fixture.
///
/// Records every `submit` and `cancel` call for assertion. Does *not* synthesize `ProbeResponse`s:
/// a test that needs an answer steps its `Input::ProbeResponse`.
///
/// `MockProber` is the right fixture for *bin / integration* tests that need to assert "the engine
/// emitted these probe operations to the prober" without spinning up a real `WorkerProber` against
/// a `tempfile::TempDir`. Real-fs round-trip tests use `WorkerProber`.
#[derive(Debug, Default)]
pub struct MockProber {
    submitted: RefCell<Vec<ProbeRequest>>,
    cancelled: RefCell<Vec<WatchId>>,
}

impl MockProber {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drain the recorded `submit` calls.
    #[must_use]
    pub fn take_submitted(&self) -> Vec<ProbeRequest> {
        self.submitted.take()
    }

    /// Drain the recorded `cancel` calls.
    #[must_use]
    pub fn take_cancelled(&self) -> Vec<WatchId> {
        self.cancelled.take()
    }
}

impl Prober for MockProber {
    fn submit(&self, request: ProbeRequest) {
        self.submitted.borrow_mut().push(request);
    }

    fn cancel(&self, owner: WatchId) {
        self.cancelled.borrow_mut().push(owner);
    }
}

/// The engine's end of the prober, as a test holds it: each response sent on as it came.
#[derive(Debug)]
pub struct EngineIn(pub Sender<ProbeResponse>);

impl ProberResponseSender for EngineIn {
    fn send(&self, response: ProbeResponse) -> Result<(), SendError> {
        self.0.send(response).map_err(|_| SendError)
    }
}
