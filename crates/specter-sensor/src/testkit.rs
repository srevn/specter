//! Test fixtures: pure-Rust mocks of the watcher and the prober, and [`kernel`], what a test makes
//! the kernel do that `std` has no call for.
//!
//! The mock watcher holds the watches it installed; tests inject events for `drain_ready` to deliver
//! synchronously. It owns a `UnixStream::pair()` readiness substrate: every `inject` /
//! `inject_overflow` writes one byte to the write side, making the read side (the `AsFd` surface)
//! readable; `drain_ready` reads the substrate to empty before draining the queued events. This pins
//! the edge-triggered readiness contract `FsWatcher` requires — a reactor (`mio::Poll`, `libc::poll`,
//! etc.) registering [`AsFd::as_fd`] observes the same drain-or-stall semantics as a real kqueue /
//! inotify fd.
//!
//! The mocks hold no FFI, no kqueue and no platform gates — they compile on every Unix target (Linux
//! CI, macOS dev, FreeBSD prod). Production builds opt out via the `testkit` Cargo feature.

pub mod kernel;

use crate::{FsWatcher, OverflowScope, Prober, WatchCount, WatchFailure, WatcherEvent};
use slotmap::SecondaryMap;
use specter_core::{
    ClassSet, DirMeta, EntryStat, FsEvent, FsIdentity, ProbeRequest, ProfileId, ResourceId,
    WatchOutcome,
};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// The stat a bind answers with at a path no test served: a directory at the zero identity, stamped
/// the epoch, the root meta [`dir_snap`](specter_core::testkit::dir_snap) and
/// [`dir_snap_nested`](specter_core::testkit::dir_snap_nested) list under.
///
/// A view holding that root, an anchor seeded with such a listing or an entry `covered` by one, reads
/// it as read; any other reads another object, so a test whose binds meet entries its fixtures read
/// serves their stats ([`MockFsWatcher::serve`]).
pub const UNSERVED_STAT: EntryStat =
    EntryStat::Dir(DirMeta::synthetic(SystemTime::UNIX_EPOCH, FsIdentity::synthetic(0, 0)));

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
    /// [`WatcherEvent::Fs`] before any queued overflow scopes (preserves the natural "events first,
    /// kernel signals last" ordering the bin's loop expects).
    pub queued_events: Vec<(ResourceId, FsEvent)>,
    /// Overflow scopes queued for delivery on the next `drain_ready` call
    /// ([`Self::inject_overflow`]). Drained into [`WatcherEvent::Overflow`] **after** the
    /// per-resource events.
    queued_overflow: Vec<OverflowScope>,
    /// Events the mock owes, as a backend owes what a `watch` found of another slot: handed over
    /// first at the next `drain_ready`, announced by no readiness byte ([`Self::owe`]).
    owed: Vec<(ResourceId, FsEvent)>,
    /// Set by [`Self::answer_next_watch`]: what the next `watch()` calls answer, in turn, each
    /// consumed by the call it answers.
    pub answers: VecDeque<WatchOutcome>,
    /// What a bind stats at a path, as a test serves it ([`Self::serve`]); [`UNSERVED_STAT`]
    /// elsewhere.
    stats: BTreeMap<PathBuf, EntryStat>,
    /// Read side of the readiness substrate, set non-blocking. A reactor (`mio::Poll`, `libc::poll`)
    /// registering [`AsFd::as_fd`] sees this fd; it becomes readable when `inject` /
    /// `inject_overflow` has written to `write_fd` and `drain_ready` has not yet drained it.
    /// Edge-triggered semantics require `drain_ready` to read to empty before returning — otherwise
    /// the next inject would not trigger a fresh edge.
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
            queued_overflow: Vec::new(),
            owed: Vec::new(),
            answers: VecDeque::new(),
            stats: BTreeMap::new(),
            read_fd,
            write_fd,
        }
    }

    /// Queue a per-resource event for delivery on the next `drain_ready` call. The queue drains
    /// entirely on drain — caller is responsible for re-injecting between successive drains. Bumps
    /// the readiness substrate so a reactor on [`AsFd::as_fd`] sees the fd transition to readable.
    pub fn inject(&mut self, resource: ResourceId, ev: FsEvent) {
        self.queued_events.push((resource, ev));
        self.bump_fd();
    }

    /// Queue an overflow signal for delivery on the next `drain_ready` call. Drained into
    /// [`WatcherEvent::Overflow`] **after** any queued per-resource events on the same drain,
    /// mirroring the inotify backend's natural ordering (`Fs` events for the records preceding the
    /// overflow marker; `Overflow` once the kernel signals the queue ran dry). Bumps the readiness
    /// substrate so a reactor on [`AsFd::as_fd`] sees the fd transition to readable.
    ///
    /// Useful for engine / bin tests that need to assert the `Overflow` routing path without spinning
    /// up a real inotify instance and stressing it past `max_queued_events`.
    pub fn inject_overflow(&mut self, scope: OverflowScope) {
        self.queued_overflow.push(scope);
        self.bump_fd();
    }

    /// Owe `ev` at `resource`: the next `drain_ready` hands it over first, and no readiness byte
    /// announces it.
    pub fn owe(&mut self, resource: ResourceId, ev: FsEvent) {
        self.owed.push((resource, ev));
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

impl FsWatcher for MockFsWatcher {
    /// Read at every record: a reactor steps each injection as it comes ([`PacedMockFsWatcher`] paces
    /// one).
    const PACE: Duration = Duration::ZERO;

    /// A slot the mock holds is kept, any other placed, each with the stat served for its path; an
    /// answer a test set for this call overrides it.
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        let stat = self.stats.get(path.as_ref()).copied().unwrap_or(UNSERVED_STAT);
        let answer = self.answers.pop_front().unwrap_or_else(|| {
            if self.installed.contains_key(resource) {
                WatchOutcome::Kept(stat)
            } else {
                WatchOutcome::Placed(stat)
            }
        });
        if let WatchOutcome::Kept(_) | WatchOutcome::Placed(_) = answer {
            self.installed.insert(resource, MockEntry { path: path.to_path_buf(), events });
        }
        answer
    }

    fn unwatch(&mut self, resource: ResourceId) {
        self.installed.remove(resource);
    }

    fn owes(&self) -> bool {
        !self.owed.is_empty()
    }

    fn count(&self) -> WatchCount {
        WatchCount { held: self.installed.len(), share: None }
    }

    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> io::Result<usize> {
        // 1. Drain the readiness substrate to empty. Edge-triggered reactors require this: leaving
        //    residual bytes strands the next event behind a missing not-readable→readable edge.
        let mut sink = [0u8; 64];
        loop {
            match (&self.read_fd).read(&mut sink) {
                // Got bytes — re-loop to drain more.
                Ok(n) if n > 0 => {}
                // `Ok(0)` is socket EOF — unreachable here because we own `write_fd` and it lives
                // as long as `self`. Treat as drained anyway to keep the loop terminal under any
                // future refactor.
                Ok(_) => break,
                // EAGAIN under O_NONBLOCK: substrate is empty.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                // Spurious EINTR — re-loop. Highly improbable on a non-blocking socket (the kernel
                // returns before any signal can preempt), but cheap defence-in-depth.
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // Mock — swallow any other error rather than fail the drain; the queued-events path
                // below still delivers.
                Err(_) => break,
            }
        }
        // 2. Hand over what the mock owes, then drain queued events, each injection a record read.
        let owed = std::mem::take(&mut self.owed);
        out.extend(owed.into_iter().map(|(resource, event)| WatcherEvent::Fs { resource, event }));
        let fs = std::mem::take(&mut self.queued_events);
        let overflow = std::mem::take(&mut self.queued_overflow);
        let read = fs.len() + overflow.len();
        out.extend(fs.into_iter().map(|(resource, event)| WatcherEvent::Fs { resource, event }));
        out.extend(overflow.into_iter().map(|scope| WatcherEvent::Overflow { scope }));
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

impl FsWatcher for PacedMockFsWatcher {
    const PACE: Duration = Duration::from_millis(100);

    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.0.watch(resource, path, events)
    }

    fn unwatch(&mut self, resource: ResourceId) {
        self.0.unwatch(resource);
    }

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
/// Records every `submit` and `cancel` call into `Mutex<Vec<...>>`s for assertion. Does *not*
/// synthesize `ProbeResponse`s: a test that needs an answer steps its `Input::ProbeResponse`.
///
/// `MockProber` is the right fixture for *bin / integration* tests that need to assert "the engine
/// emitted these probe operations to the prober" without spinning up a real `WorkerProber` against
/// a `tempfile::TempDir`. Real-fs round-trip tests use `WorkerProber`.
#[derive(Debug, Default)]
pub struct MockProber {
    submitted: Mutex<Vec<ProbeRequest>>,
    cancelled: Mutex<Vec<ProfileId>>,
}

impl MockProber {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drain the recorded `submit` calls.
    #[must_use]
    pub fn take_submitted(&self) -> Vec<ProbeRequest> {
        std::mem::take(&mut self.submitted.lock().expect("MockProber poisoned"))
    }

    /// Drain the recorded `cancel` calls.
    #[must_use]
    pub fn take_cancelled(&self) -> Vec<ProfileId> {
        std::mem::take(&mut self.cancelled.lock().expect("MockProber poisoned"))
    }
}

impl Prober for MockProber {
    fn submit(&self, req: ProbeRequest) {
        self.submitted.lock().expect("MockProber poisoned").push(req);
    }

    fn cancel(&self, owner: ProfileId) {
        self.cancelled.lock().expect("MockProber poisoned").push(owner);
    }
}
