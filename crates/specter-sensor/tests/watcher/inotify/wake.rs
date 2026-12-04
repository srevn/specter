//! Non-blocking-drain semantics on the inotify watcher.
//!
//! The trait contract: [`FsWatcher::drain_ready`] is non-blocking, [`AsFd::as_fd`] is the readiness
//! substrate, and the caller blocks via a reactor (mio::Poll) on the fd. Linux twin of
//! `kqueue_wake.rs` — pins the same contract against the kernel-backed inotify fd.

// `iter_with_drain`: `buf.drain(..)` is the canonical way to consume a `Vec` while preserving its
// allocation across drain-loop iterations.
#![allow(clippy::iter_with_drain)]
#![cfg(target_os = "linux")]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatcherEvent};
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// `drain_ready` on a watcher with no pending kernel records returns `Ok(0)` promptly without
/// blocking. The trait's non-blocking contract: the caller blocks via a reactor on `AsFd::as_fd`,
/// not inside the watcher.
#[test]
fn drain_ready_returns_promptly_on_empty_queue() {
    let mut w = InotifyWatcher::new().unwrap();
    let mut buf: Vec<WatcherEvent> = Vec::new();
    let start = Instant::now();
    let n = w.drain_ready(&mut buf).expect("drain ok");
    let elapsed = start.elapsed();
    assert_eq!(n, 0, "an empty queue holds no record");
    assert!(buf.is_empty());
    assert!(elapsed < Duration::from_millis(50), "drain_ready must not block; took {elapsed:?}");
    drop(w);
}

/// A `mio::Poll` registered on the watcher's `AsFd::as_fd()` observes the canonical "register → poll
/// → drain → idle" sequence the production driver exercises against a real inotify fd. Linux twin
/// of `kqueue_wake::poll_then_drain_returns_kernel_events`.
#[test]
fn poll_then_drain_returns_kernel_events() {
    let tmp = TempDir::new().unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());
    let dir: Arc<Path> = Arc::from(tmp.path());
    let outcome = w.watch(r, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir ok: {outcome:?}");

    let mut poll = Poll::new().unwrap();
    let raw = w.as_fd().as_raw_fd();
    poll.registry().register(&mut SourceFd(&raw), Token(0), Interest::READABLE).expect("register");

    // Trigger a kernel event.
    std::fs::write(tmp.path().join("a"), "x").unwrap();

    // Block on the reactor; drain on every readable edge until the expected event lands or the
    // deadline elapses.
    let mut events = Events::with_capacity(4);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_event = false;
    let mut buf: Vec<WatcherEvent> = Vec::new();
    while Instant::now() < deadline && !saw_event {
        let timeout = (deadline - Instant::now()).min(Duration::from_millis(100));
        poll.poll(&mut events, Some(timeout)).expect("poll");
        buf.clear();
        w.drain_ready(&mut buf).expect("drain");
        for ev in buf.drain(..) {
            if let WatcherEvent::Fs { resource, event: FsEvent::Changed(c) } = ev
                && resource == r
                && c.contains(ClassSet::STRUCTURE)
            {
                saw_event = true;
            }
        }
    }
    assert!(saw_event, "registered reactor must observe a structure change");
    drop(w);
}

/// A drain answers the records it read, though none made an event: a chmod raises a record on a file
/// watched for its content, which the watcher judges to say nothing of its bytes.
#[test]
fn a_drain_answers_the_records_it_read_though_none_made_an_event() {
    let tmp = TempDir::new().unwrap();
    let f = tmp.path().join("f");
    fs::write(&f, "x").unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());
    let outcome = w.watch(r, &Arc::from(f.as_path()), ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch f ok: {outcome:?}");

    fs::set_permissions(&f, Permissions::from_mode(0o600)).unwrap();
    assert!(queued(&w, Duration::from_secs(2)), "a record is queued within two seconds");
    let mut buf: Vec<WatcherEvent> = Vec::new();
    assert_eq!(w.drain_ready(&mut buf).expect("drain"), 1, "the chmod's record is read");
    assert!(buf.is_empty(), "and makes no event: {buf:?}");
}

/// A record queued inside a run of calls — asks or let-gos — is read off the kernel's queue by the
/// call a pace after it, and waits for the next drain, which hands it over and counts it though the
/// queue holds no more of it: the watcher owes that drain, as no record is left to wake a poll for
/// it. A let-go queues its own `IN_IGNORED` after its read.
#[test]
fn a_record_read_inside_a_run_of_calls_waits_for_the_next_drain() {
    for let_go in [false, true] {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        let mut w = InotifyWatcher::new().unwrap();
        let mut sm = SlotMap::<ResourceId, ()>::with_key();
        let (ra, rb) = (sm.insert(()), sm.insert(()));
        for (r, path) in [(ra, &a), (rb, &b)] {
            fs::write(path, "x").unwrap();
            let outcome = w.watch(r, &Arc::from(path.as_path()), ClassSet::CONTENT);
            assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch ok: {outcome:?}");
        }

        OpenOptions::new().append(true).open(&a).unwrap().write_all(b"y").unwrap();
        assert!(queued(&w, Duration::from_secs(2)), "a record is queued within two seconds");
        assert!(!w.owes(), "a record no read took is the kernel's");
        std::thread::sleep(InotifyWatcher::PACE);
        if let_go {
            w.unwatch(rb);
        } else {
            let outcome = w.watch(rb, &Arc::from(b.as_path()), ClassSet::CONTENT);
            assert!(matches!(outcome, WatchOutcome::Kept(_)), "b kept: {outcome:?}");
            assert!(!queued(&w, Duration::ZERO), "the ask a pace after it read the record");
        }
        assert!(w.owes(), "the call a pace after it read the record; let go: {let_go}");

        let mut buf: Vec<WatcherEvent> = Vec::new();
        assert!(w.drain_ready(&mut buf).expect("drain") > 0, "the drain counts what the call read");
        assert!(
            matches!(
                buf.as_slice(),
                [WatcherEvent::Fs { resource, event: FsEvent::Changed(classes) }]
                    if *resource == ra && classes.contains(ClassSet::CONTENT)
            ),
            "a's write, handed over: {buf:?}"
        );
        assert!(!w.owes(), "handed over once");
    }
}

/// Whether `w` holds a record, waiting `within` at most.
fn queued(w: &impl AsFd, within: Duration) -> bool {
    let mut poll = Poll::new().unwrap();
    let raw = w.as_fd().as_raw_fd();
    poll.registry().register(&mut SourceFd(&raw), Token(0), Interest::READABLE).expect("register");
    let mut events = Events::with_capacity(1);
    poll.poll(&mut events, Some(within)).expect("poll");
    !events.is_empty()
}
