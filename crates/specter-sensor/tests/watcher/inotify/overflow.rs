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

use specter_core::testkit::key;
use specter_core::{ClassSet, OverflowScope, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatcherEvent};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

/// The queue cap past which the tests skip: they would make millions of files, and run for minutes.
const GEN_CAP: usize = 25_000;

/// The per-instance queue cap, where it is below [`GEN_CAP`]; `None` ⇒ skip.
fn read_max_queued_events() -> Option<usize> {
    let Some(queue_cap) = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
        .ok()
        .and_then(|s| s.trim().parse().ok())
    else {
        eprintln!("skipping inotify::overflow: cannot read /proc/sys/fs/inotify/max_queued_events");
        return None;
    };
    if queue_cap >= GEN_CAP {
        eprintln!(
            "skipping inotify::overflow: max_queued_events = {queue_cap}, \
             >= {GEN_CAP} test cap. Lower with `echo 1024 | sudo tee \
             /proc/sys/fs/inotify/max_queued_events` and rerun, or run on \
             a low-limit container."
        );
        return None;
    }
    Some(queue_cap)
}

/// A watcher whose watch at `resource`, on a fresh directory, has overflowed its queue: `queue_cap`
/// and some more files made there with no drain, each raising an `IN_CREATE`. `None` ⇒ skip.
fn overflowed(queue_cap: usize, resource: ResourceId) -> Option<(TempDir, InotifyWatcher)> {
    let temp_dir = TempDir::new().unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let dir: Arc<Path> = Arc::from(temp_dir.path());
    let outcome = watcher.watch(resource, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir: {outcome:?}");
    for index in 0..queue_cap + 2_000 {
        // `OpenOptions::create_new` minimizes per-file overhead vs `std::fs::write`. The kernel only
        // sees `IN_CREATE`.
        if std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(temp_dir.path().join(format!("c{index}")))
            .is_err()
        {
            // RLIMIT_NOFILE or disk pressure: bail and skip.
            eprintln!("skipping inotify::overflow: file creation failed at i={index}");
            return None;
        }
    }
    Some((temp_dir, watcher))
}

#[test]
fn massive_event_burst_emits_overflow() {
    let Some(queue_cap) = read_max_queued_events() else {
        return;
    };
    let dir_resource = key(1);
    let Some((_temp_dir, mut watcher)) = overflowed(queue_cap, dir_resource) else {
        return;
    };

    let mut buf: Vec<WatcherEvent> = Vec::new();
    watcher.drain_ready(&mut buf).expect("drain");
    let overflows =
        buf.iter().filter(|event| matches!(event, WatcherEvent::Overflow { .. })).count();
    assert_eq!(
        overflows,
        1,
        "one overflow, after a burst past max_queued_events = {queue_cap}, in a drain of {} events",
        buf.len()
    );
    assert!(
        matches!(buf.last(), Some(WatcherEvent::Overflow { scope: OverflowScope::Global })),
        "a Global overflow, after what its drain heard: {buf:?}"
    );
}

/// An overflow a read inside a run of asks meets is told by the next drain, after the events of the
/// records read with it, and by no drain after.
#[test]
fn an_overflow_read_inside_a_run_of_asks_is_told_once_by_the_next_drain() {
    let Some(queue_cap) = read_max_queued_events() else {
        return;
    };
    let (dir_resource, other_resource) = (key(1), key(2));
    let Some((_temp_dir, mut watcher)) = overflowed(queue_cap, dir_resource) else {
        return;
    };
    std::thread::sleep(InotifyWatcher::PACE);
    let other = TempDir::new().unwrap();
    let outcome = watcher.watch(other_resource, &Arc::from(other.path()), ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch other: {outcome:?}");
    assert!(watcher.owes(), "the ask read the queue, its overflow with it");

    let mut buf: Vec<WatcherEvent> = Vec::new();
    watcher.drain_ready(&mut buf).expect("drain");
    let overflows =
        buf.iter().filter(|event| matches!(event, WatcherEvent::Overflow { .. })).count();
    assert_eq!(overflows, 1, "told once: {buf:?}");
    assert!(
        matches!(buf.last(), Some(WatcherEvent::Overflow { scope: OverflowScope::Global })),
        "after the events read with it: {buf:?}"
    );
    buf.clear();
    watcher.drain_ready(&mut buf).expect("drain");
    assert!(
        !buf.iter().any(|event| matches!(event, WatcherEvent::Overflow { .. })),
        "and by no drain after: {buf:?}"
    );
}
