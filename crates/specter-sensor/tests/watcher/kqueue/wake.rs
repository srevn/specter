//! Non-blocking-drain semantics on the kqueue watcher.
//!
//! The trait contract: [`FsWatcher::drain_ready`] is non-blocking, [`AsFd::as_fd`] is the readiness
//! substrate, and the caller blocks via a reactor (mio::Poll) on the fd. macOS / FreeBSD only —
//! kqueue is BSD-only.

// `iter_with_drain`: `buf.drain(..)` is the canonical way to consume a `Vec` while preserving its
// allocation across drain-loop iterations.
#![allow(clippy::iter_with_drain)]
#![cfg(any(target_os = "macos", target_os = "freebsd"))]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher, WatcherEvent};
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// `drain_ready` on a watcher with no pending kernel records returns `Ok(0)` promptly without
/// blocking. The trait's non-blocking contract: the caller blocks via a reactor on `AsFd::as_fd`,
/// not inside the watcher.
#[test]
fn drain_ready_returns_promptly_on_empty_queue() {
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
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
/// → drain → idle" sequence the production driver exercises against a real kqueue fd. BSD twin of
/// the `MockFsWatcher::as_fd_becomes_readable_after_inject` testkit test — pins that the trait's
/// readiness contract holds against the kernel-backed fd.
#[test]
fn poll_then_drain_returns_kernel_events() {
    let tmp = TempDir::new().unwrap();
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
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
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());
    let outcome = w.watch(r, &Arc::from(f.as_path()), ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch f ok: {outcome:?}");

    fs::set_permissions(&f, Permissions::from_mode(0o600)).unwrap();
    queued(&w);
    let mut buf: Vec<WatcherEvent> = Vec::new();
    assert_eq!(w.drain_ready(&mut buf).expect("drain"), 1, "the chmod's record is read");
    assert!(buf.is_empty(), "and makes no event: {buf:?}");
}

/// A drain reads what the queue holds when it is taken: under writers that never pause, a note a
/// file, though each file's note is queued again while the drain reads.
#[test]
fn a_drain_reads_what_is_queued_when_it_is_taken() {
    const FILES: usize = 4;
    let tmp = TempDir::new().unwrap();
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let files: Vec<PathBuf> = (0..FILES).map(|i| tmp.path().join(format!("f{i}"))).collect();
    for f in &files {
        fs::write(f, "").unwrap();
        let outcome = w.watch(sm.insert(()), &Arc::from(f.as_path()), ClassSet::CONTENT);
        assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch {f:?} ok: {outcome:?}");
    }
    // Each writer's first write queues its file's note before the barrier lets the drain go.
    let (written, stop) = (&Barrier::new(FILES + 1), &AtomicBool::new(false));
    let read = thread::scope(|scope| {
        for f in &files {
            scope.spawn(move || {
                let mut f = OpenOptions::new().append(true).open(f).unwrap();
                f.write_all(b"x").unwrap();
                written.wait();
                while !stop.load(Ordering::Relaxed) {
                    f.write_all(b"x").unwrap();
                }
            });
        }
        written.wait();
        thread::sleep(Duration::from_millis(20));
        let read = w.drain_ready(&mut Vec::new()).expect("drain");
        stop.store(true, Ordering::Relaxed);
        read
    });
    assert_eq!(read, FILES, "a note a file");
}

/// Wait, two seconds at most, until `w` holds a record.
fn queued(w: &impl AsFd) {
    let mut poll = Poll::new().unwrap();
    let raw = w.as_fd().as_raw_fd();
    poll.registry().register(&mut SourceFd(&raw), Token(0), Interest::READABLE).expect("register");
    let mut events = Events::with_capacity(1);
    poll.poll(&mut events, Some(Duration::from_secs(2))).expect("poll");
    assert!(!events.is_empty(), "a record is queued within two seconds");
}
