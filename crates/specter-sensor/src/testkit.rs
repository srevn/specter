//! Test fixtures: pure-Rust mocks of the watcher and the prober, and [`kernel`], what a test makes
//! the kernel do that `std` has no call for.
//!
//! The mock watcher records every mutator call into a `Vec<WatcherCall>`; tests inject events for
//! `drain_ready` to deliver synchronously. It owns a `UnixStream::pair()` readiness substrate: every
//! `inject` / `inject_overflow` writes one byte to the write side, making the read side (the `AsFd`
//! surface) readable; `drain_ready` reads the substrate to empty before draining the queued events.
//! This pins the edge-triggered readiness contract `FsWatcher` requires — a reactor (mio::Poll,
//! libc::poll, etc.) registering [`AsFd::as_fd`] observes the same drain-or-stall semantics as a
//! real kqueue / inotify fd.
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

/// The stat a bind answers with at a path no test served.
///
/// It is a directory no view holds, so a view compared with it reads another object: a test whose
/// binds meet entries its fixtures read serves their stats ([`MockFsWatcher::serve`]).
pub const UNSERVED_STAT: EntryStat =
    EntryStat::Dir(DirMeta::synthetic(SystemTime::UNIX_EPOCH, FsIdentity::synthetic(0, 0)));

/// One recorded call into the watcher's mutator surface.
#[derive(Debug, Clone)]
pub enum WatcherCall {
    Watch { resource: ResourceId, path: PathBuf, events: ClassSet },
    Unwatch { resource: ResourceId },
}

/// Live record of a watch the mock holds. One entry per resource a `watch()` kept or placed; cleared
/// on `unwatch()`. Tests inspect this for the post-install state without walking the call log.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct MockEntry {
    pub path: PathBuf,
    pub events: ClassSet,
}

#[derive(Debug)]
pub struct MockFsWatcher {
    /// Append-only log of every mutator call. Ordering is the order of invocation — useful for
    /// asserting cross-step sequences.
    pub calls: Vec<WatcherCall>,
    /// The watches the mock holds: `r ∈ installed` ⇔ a `watch(r)` kept or placed one and no
    /// `unwatch(r)` has cleared it since — an answer that keeps or places nothing leaves the slot
    /// as it was, as a watcher's does.
    pub installed: SecondaryMap<ResourceId, MockEntry>,
    /// Per-resource events queued for delivery on the next `drain_ready` call. Drained into
    /// [`WatcherEvent::Fs`] before any queued overflow scopes (preserves the natural "events first,
    /// kernel signals last" ordering the bin's loop expects).
    pub queued_events: Vec<(ResourceId, FsEvent)>,
    /// Overflow scopes queued for delivery on the next `drain_ready` call. Drained into
    /// [`WatcherEvent::Overflow`] **after** the per-resource events. Tests use this to exercise the
    /// bin's overflow-routing path without wiring a real inotify backend.
    pub queued_overflow: Vec<OverflowScope>,
    /// Events the mock owes, as a backend owes what a `watch` found of another slot: handed over
    /// first at the next `drain_ready`, announced by no readiness byte ([`Self::owe`]).
    pub owed: Vec<(ResourceId, FsEvent)>,
    /// Set by [`Self::answer_next_watch`]: what the next `watch()` calls answer, in turn, each
    /// consumed by the call it answers.
    pub answers: VecDeque<WatchOutcome>,
    /// What a bind stats at a path, as a test serves it ([`Self::serve`]); [`UNSERVED_STAT`]
    /// elsewhere.
    pub stats: BTreeMap<PathBuf, EntryStat>,
    /// Read side of the readiness substrate, set non-blocking. A reactor (mio::Poll, libc::poll)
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
            calls: Vec::new(),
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
    pub fn inject(&mut self, r: ResourceId, ev: FsEvent) {
        self.queued_events.push((r, ev));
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

    /// Owe `ev` at `r`: the next `drain_ready` hands it over first, and no readiness byte announces
    /// it.
    pub fn owe(&mut self, r: ResourceId, ev: FsEvent) {
        self.owed.push((r, ev));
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

    /// Currently-registered event-class mask for `r`, derived from the last lifecycle op in `calls`:
    ///
    /// - Returns `Some(events)` if the most recent op for `r` is a `Watch` (regardless of whether
    ///   that `Watch` succeeded — see [`fail_next_watch`](Self::fail_next_watch)).
    /// - Returns `None` if the most recent op is `Unwatch` or if `r` has no lifecycle ops in the
    ///   call log.
    ///
    /// The engine emits a fresh `WatchOp::Watch` whenever `Resource.events_union` widens or narrows,
    /// so the latest `Watch` reflects the engine's current per-Resource union.
    #[must_use]
    pub fn registered_events(&self, r: ResourceId) -> Option<ClassSet> {
        for c in self.calls.iter().rev() {
            match c {
                WatcherCall::Watch { resource, events, .. } if *resource == r => {
                    return Some(*events);
                }
                WatcherCall::Unwatch { resource } if *resource == r => return None,
                _ => {}
            }
        }
        None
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
    fn watch(&mut self, r: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.calls.push(WatcherCall::Watch { resource: r, path: path.to_path_buf(), events });
        let stat = self.stats.get(path.as_ref()).copied().unwrap_or(UNSERVED_STAT);
        let answer = self.answers.pop_front().unwrap_or_else(|| {
            if self.installed.contains_key(r) {
                WatchOutcome::Kept(stat)
            } else {
                WatchOutcome::Placed(stat)
            }
        });
        if let WatchOutcome::Kept(_) | WatchOutcome::Placed(_) = answer {
            self.installed.insert(r, MockEntry { path: path.to_path_buf(), events });
        }
        answer
    }

    fn unwatch(&mut self, r: ResourceId) {
        self.calls.push(WatcherCall::Unwatch { resource: r });
        self.installed.remove(r);
    }

    fn owes(&self) -> bool {
        !self.owed.is_empty()
    }

    fn count(&self) -> WatchCount {
        WatchCount { held: self.installed.len(), share: None }
    }

    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> Result<usize, WatchFailure> {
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

    fn watch(&mut self, r: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome {
        self.0.watch(r, path, events)
    }

    fn unwatch(&mut self, r: ResourceId) {
        self.0.unwatch(r);
    }

    fn owes(&self) -> bool {
        self.0.owes()
    }

    fn count(&self) -> WatchCount {
        self.0.count()
    }

    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> Result<usize, WatchFailure> {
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
    pub submitted: Mutex<Vec<ProbeRequest>>,
    pub cancelled: Mutex<Vec<ProfileId>>,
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

#[cfg(test)]
mod tests {
    use super::MockFsWatcher;
    use crate::{FsWatcher, WatchFailure};
    use slotmap::SlotMap;
    use specter_core::{ClassSet, ResourceId, WatchOutcome};
    use std::path::Path;
    use std::sync::Arc;

    fn fresh_resource_ids(n: usize) -> Vec<ResourceId> {
        let mut sm = SlotMap::<ResourceId, ()>::with_key();
        (0..n).map(|_| sm.insert(())).collect()
    }

    // ---------------------------------------------------------------- registered_events

    /// `registered_events` reads the events on the latest `Watch` call. The engine emits a fresh
    /// `Watch` whenever `Resource.events_union` changes, so the latest call reflects the current
    /// per-Resource union.
    #[test]
    fn registered_events_returns_latest_watch_mask() {
        let ids = fresh_resource_ids(1);
        let mut w = MockFsWatcher::new();
        let path: Arc<Path> = Arc::from(Path::new("/tmp/a"));

        let first = w.watch(ids[0], &path, ClassSet::CONTENT);
        assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
        assert_eq!(w.registered_events(ids[0]), Some(ClassSet::CONTENT));

        let second = w.watch(ids[0], &path, ClassSet::CONTENT | ClassSet::METADATA);
        assert!(matches!(second, WatchOutcome::Kept(_)), "{second:?}");
        assert_eq!(
            w.registered_events(ids[0]),
            Some(ClassSet::CONTENT | ClassSet::METADATA),
            "second Watch should overshadow the first"
        );
    }

    #[test]
    fn registered_events_returns_none_after_unwatch() {
        let ids = fresh_resource_ids(1);
        let mut w = MockFsWatcher::new();
        let path: Arc<Path> = Arc::from(Path::new("/tmp/a"));

        let outcome = w.watch(ids[0], &path, ClassSet::STRUCTURE);
        assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");
        w.unwatch(ids[0]);
        assert_eq!(w.registered_events(ids[0]), None);
    }

    #[test]
    fn registered_events_returns_none_for_never_watched() {
        let ids = fresh_resource_ids(2);
        let mut w = MockFsWatcher::new();
        let path: Arc<Path> = Arc::from(Path::new("/tmp/a"));

        let outcome = w.watch(ids[0], &path, ClassSet::EMPTY);
        assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");
        // ids[1] was never watched; registered_events should return None.
        assert_eq!(w.registered_events(ids[1]), None);
    }

    #[test]
    fn registered_events_after_rewatch_returns_new_mask_even_if_failed() {
        // The latest `Watch` op's events are returned regardless of whether the call succeeded —
        // `installed` tracks success, but the helper consumes the call log directly. This documents
        // the contract for tests that arm `fail_next_watch` to simulate FD-pressure on a re-register.
        let ids = fresh_resource_ids(1);
        let mut w = MockFsWatcher::new();
        let path: Arc<Path> = Arc::from(Path::new("/tmp/a"));

        let first = w.watch(ids[0], &path, ClassSet::CONTENT);
        assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
        w.fail_next_watch(WatchFailure::Pressure { errno: libc::EMFILE });
        let _ = w.watch(ids[0], &path, ClassSet::CONTENT | ClassSet::METADATA);
        // Helper reads the call log — sees the failed Watch attempt with the widened mask.
        assert_eq!(w.registered_events(ids[0]), Some(ClassSet::CONTENT | ClassSet::METADATA));
    }
}
