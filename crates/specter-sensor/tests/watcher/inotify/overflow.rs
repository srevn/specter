//! `IN_Q_OVERFLOW` round-trip — when the per-instance event queue overflows, the kernel emits a
//! synthetic record with `wd = -1` and `mask = IN_Q_OVERFLOW`. The watcher lifts it to
//! [`WatcherEvent::Overflow`] (`scope: Global`); the bin then posts [`Input::SensorOverflow`] to
//! the engine, which reseeds every in-scope Profile.
//!
//! The per-instance queue size is `/proc/sys/fs/inotify/max_queued_events` (default `16384`). To
//! exercise overflow without root, we'd need to generate >16k events between drains — feasible but
//! slow. Easier: lower the queue cap by writing to that sysctl. Both paths require some privilege
//! (root can write `/proc/sys/...`; non-root just needs to be patient).
//!
//! The tests take the **non-root patient** path: a large burst of structural events on a Dir watch,
//! with no drain between, overflows the queue, and [`WatcherEvent::Overflow`] is emitted once, after
//! the rest of its drain — whether a drain read the overflow, or an ask inside a run of them, which
//! leaves it to the next drain. Where the cap is too high for a burst to reach, they skip cleanly.
//!
//! Linux only.

#![cfg(target_os = "linux")]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, OverflowScope, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatcherEvent};
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The queue cap past which the tests skip: they would make millions of files, and run for minutes.
const GEN_CAP: usize = 25_000;

/// The per-instance queue cap, where it is below [`GEN_CAP`]; `None` ⇒ skip.
fn read_max_queued_events() -> Option<usize> {
    let Some(queue_cap) = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
        .ok()
        .and_then(|s| s.trim().parse().ok())
    else {
        eprintln!("skipping inotify_overflow: cannot read /proc/sys/fs/inotify/max_queued_events");
        return None;
    };
    if queue_cap >= GEN_CAP {
        eprintln!(
            "skipping inotify_overflow: max_queued_events = {queue_cap}, \
             >= {GEN_CAP} test cap. Lower with `echo 1024 | sudo tee \
             /proc/sys/fs/inotify/max_queued_events` and rerun, or run on \
             a low-limit container."
        );
        return None;
    }
    Some(queue_cap)
}

/// A watcher whose watch `r_dir` of a fresh directory has overflowed its queue: `queue_cap` and some
/// more files made there with no drain, each raising an `IN_CREATE`. `None` ⇒ skip.
fn overflowed(queue_cap: usize, r_dir: ResourceId) -> Option<(TempDir, InotifyWatcher)> {
    let tmp = TempDir::new().unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let dir: Arc<Path> = Arc::from(tmp.path());
    let outcome = w.watch(r_dir, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir: {outcome:?}");
    for i in 0..queue_cap + 2_000 {
        // `OpenOptions::create_new` minimizes per-file overhead vs `std::fs::write`. The kernel only
        // sees `IN_CREATE`.
        if std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(tmp.path().join(format!("c{i}")))
            .is_err()
        {
            // RLIMIT_NOFILE or disk pressure: bail and skip.
            eprintln!("skipping inotify_overflow: file creation failed at i={i}");
            return None;
        }
    }
    Some((tmp, w))
}

#[test]
fn massive_event_burst_emits_overflow() {
    let Some(queue_cap) = read_max_queued_events() else {
        return;
    };
    let r_dir = SlotMap::<ResourceId, ()>::with_key().insert(());
    let Some((_tmp, mut w)) = overflowed(queue_cap, r_dir) else {
        return;
    };

    // Register the watcher's inotify fd with mio so the drain loop blocks via the reactor.
    let mut poll = Poll::new().expect("mio Poll");
    let raw = w.as_fd().as_raw_fd();
    poll.registry()
        .register(&mut SourceFd(&raw), Token(0), Interest::READABLE)
        .expect("register inotify fd");

    // Drain everything; expect at least one `WatcherEvent::Overflow`.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut events = Events::with_capacity(8);
    let mut buf: Vec<WatcherEvent> = Vec::new();
    let mut overflow_seen = false;
    let mut total_events = 0usize;
    while Instant::now() < deadline && !overflow_seen {
        let timeout = (deadline - Instant::now()).min(Duration::from_millis(50));
        if poll.poll(&mut events, Some(timeout)).is_err() {
            break;
        }
        buf.clear();
        if w.drain_ready(&mut buf).is_err() {
            break;
        }
        total_events += buf.len();
        let overflows = buf.iter().filter(|ev| matches!(ev, WatcherEvent::Overflow { .. })).count();
        if overflows > 0 {
            assert_eq!(overflows, 1, "one overflow a drain: {buf:?}");
            assert!(
                matches!(buf.last(), Some(WatcherEvent::Overflow { scope: OverflowScope::Global })),
                "a Global overflow, after what its drain heard: {buf:?}"
            );
            overflow_seen = true;
        }
    }

    assert!(
        overflow_seen,
        "expected WatcherEvent::Overflow after a burst past max_queued_events = {queue_cap}; \
         drained {total_events} events"
    );

    drop(w);
}

/// An overflow a read inside a run of asks meets is told by the next drain, after the events of the
/// records read with it, and by no drain after.
#[test]
fn an_overflow_read_inside_a_run_of_asks_is_told_once_by_the_next_drain() {
    let Some(queue_cap) = read_max_queued_events() else {
        return;
    };
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let (r_dir, r_other) = (sm.insert(()), sm.insert(()));
    let Some((_tmp, mut w)) = overflowed(queue_cap, r_dir) else {
        return;
    };
    std::thread::sleep(InotifyWatcher::PACE);
    let other = TempDir::new().unwrap();
    let outcome = w.watch(r_other, &Arc::from(other.path()), ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch other: {outcome:?}");
    assert!(w.owes(), "the ask read the queue, its overflow with it");

    let mut buf: Vec<WatcherEvent> = Vec::new();
    w.drain_ready(&mut buf).expect("drain");
    let overflows = buf.iter().filter(|ev| matches!(ev, WatcherEvent::Overflow { .. })).count();
    assert_eq!(overflows, 1, "told once: {buf:?}");
    assert!(
        matches!(buf.last(), Some(WatcherEvent::Overflow { scope: OverflowScope::Global })),
        "after the events read with it: {buf:?}"
    );
    buf.clear();
    w.drain_ready(&mut buf).expect("drain");
    assert!(
        !buf.iter().any(|ev| matches!(ev, WatcherEvent::Overflow { .. })),
        "and by no drain after: {buf:?}"
    );
}
