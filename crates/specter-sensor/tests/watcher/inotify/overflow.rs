//! `IN_Q_OVERFLOW` round-trip — when the per-instance event queue overflows, the kernel emits a
//! synthetic record with `wd = -1` and `mask = IN_Q_OVERFLOW`. The watcher lifts it to
//! [`WatcherEvent::Overflow`], on which the engine reseeds every watch.
//!
//! The per-instance queue size is `/proc/sys/fs/inotify/max_queued_events` (default `16384`). To
//! exercise overflow without root, we'd need to generate >16k events between drains — feasible but
//! slow. Easier: lower the queue cap by writing to that sysctl. Both paths require some privilege
//! (root can write `/proc/sys/...`; non-root just needs to be patient).
//!
//! The tests take the **non-root patient** path: a large burst of structural events on a Dir watch,
//! with no drain between, overflows the queue. [`WatcherEvent::Overflow`] is emitted once, after
//! the rest of its drain — whether a drain read the overflow, or an ask inside a run of them, which
//! leaves it to the next drain — and no watch is kept by a look past it until an add has answered.
//! Where the cap is too high for a burst to reach, they skip cleanly.

use super::kept::{append, made_again};
use crate::{drain_for, queued};
use specter_core::testkit::key;
use specter_core::{
    ClassSet, EntryKind, FsEvent, LookOutcome, ResourceId, WatchFailure, WatchOutcome,
};
use specter_sensor::testkit::ModeGuard;
use specter_sensor::{FsWatcher, InotifyWatcher, Watcher, WatcherEvent};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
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

/// Overflow `watcher`'s queue by a watch at `resource`, put on a fresh directory: `queue_cap` and
/// some more files made there with no drain, each raising an `IN_CREATE`. `None` ⇒ skip.
fn overflow(
    watcher: &mut InotifyWatcher, resource: ResourceId, queue_cap: usize,
) -> Option<TempDir> {
    let temp_dir = TempDir::new().unwrap();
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
    Some(temp_dir)
}

#[test]
fn massive_event_burst_emits_overflow() {
    let Some(queue_cap) = read_max_queued_events() else {
        return;
    };
    let mut watcher = InotifyWatcher::new().unwrap();
    let Some(_flooded) = overflow(&mut watcher, key(1), queue_cap) else {
        return;
    };

    let mut buf: Vec<WatcherEvent> = Vec::new();
    watcher.drain_ready(&mut buf).expect("drain");
    let overflows = buf.iter().filter(|event| matches!(event, WatcherEvent::Overflow)).count();
    assert_eq!(
        overflows,
        1,
        "one overflow, after a burst past max_queued_events = {queue_cap}, in a drain of {} events",
        buf.len()
    );
    assert!(
        matches!(buf.last(), Some(WatcherEvent::Overflow)),
        "an overflow, after what its drain heard: {buf:?}"
    );
}

/// An overflow a read inside a run of calls meets is told by the next drain, after the events of
/// the records read with it, and by no drain after; what is queued since, no call reads before that
/// drain.
#[test]
fn an_overflow_read_inside_a_run_of_calls_ends_their_reads_and_is_told_once() {
    let Some(queue_cap) = read_max_queued_events() else {
        return;
    };
    let mut watcher = InotifyWatcher::new().unwrap();
    let Some(flooded) = overflow(&mut watcher, key(1), queue_cap) else {
        return;
    };
    let other = TempDir::new().unwrap();
    let dir: Arc<Path> = Arc::from(other.path());
    let outcome = watcher.watch(key(2), &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch other: {outcome:?}");
    assert!(watcher.owes(), "the ask read the queue, its overflow with it");
    assert!(!queued(&watcher, Duration::ZERO), "all of it");

    std::fs::write(flooded.path().join("since"), "x").unwrap();
    std::thread::sleep(InotifyWatcher::PACE);
    let outcome = watcher.watch(key(2), &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Kept(_)), "by the add made since: {outcome:?}");
    assert_eq!(watcher.look(&dir), LookOutcome::Found(EntryKind::Dir));
    assert!(queued(&watcher, Duration::ZERO), "neither the ask nor the look read on");

    let mut buf: Vec<WatcherEvent> = Vec::new();
    watcher.drain_ready(&mut buf).expect("drain");
    let overflows = buf.iter().filter(|event| matches!(event, WatcherEvent::Overflow)).count();
    assert_eq!(overflows, 1, "told once: {buf:?}");
    assert!(
        matches!(buf.last(), Some(WatcherEvent::Overflow)),
        "after the events read with it: {buf:?}"
    );
    buf.clear();
    watcher.drain_ready(&mut buf).expect("drain");
    assert!(
        !buf.iter().any(|event| matches!(event, WatcherEvent::Overflow)),
        "and by no drain after: {buf:?}"
    );
}

/// What an overflow lost may be the word that any watch went, so nothing is known to be heard past
/// it until an add answers. A file made again at its name, the word of the old one's going lost, is
/// placed anew, whatever number it took, and heard. One that stands is kept by its add, which answers
/// for each of its names. And one the daemon may no longer read, where the kernel refuses the add,
/// is refused though its watch stands.
#[test]
fn nothing_is_known_to_be_heard_past_an_overflow() {
    let Some(queue_cap) = read_max_queued_events() else {
        return;
    };
    let temp_dir = TempDir::new().unwrap();
    let [gone, first, second, closed]: [Arc<Path>; 4] =
        ["gone", "first", "second", "closed"].map(|name| Arc::from(temp_dir.path().join(name)));
    for path in [&gone, &first, &closed] {
        std::fs::write(path, "x").unwrap();
    }
    std::fs::hard_link(&first, &second).unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    for (slot, path) in (1..).zip([&gone, &first, &second, &closed]) {
        let placed = watcher.watch(key(slot), path, ClassSet::CONTENT);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");
    }
    let _closed = ModeGuard::set(&closed, 0o200);
    let Some(_flooded) = overflow(&mut watcher, key(5), queue_cap) else {
        return;
    };
    eprintln!("the number was handed on: {}", made_again(&gone));
    let mut buf: Vec<WatcherEvent> = Vec::new();
    watcher.drain_ready(&mut buf).expect("drain");
    let [WatcherEvent::Fs { resource, .. }, WatcherEvent::Overflow] = buf[..] else {
        panic!("the flooded directory's word, and none of the file that went: {buf:?}");
    };
    assert_eq!(resource, key(5));

    let mut ask = |slot, path| watcher.watch(key(slot), path, ClassSet::CONTENT);
    let again = ask(1, &gone);
    assert!(matches!(again, WatchOutcome::Placed(_)), "{again:?}");
    let by_its_add = ask(2, &first);
    assert!(matches!(by_its_add, WatchOutcome::Kept(_)), "{by_its_add:?}");
    let _closed_since = ModeGuard::set(&first, 0o200);
    let by_that_add = ask(3, &second);
    assert!(matches!(by_that_add, WatchOutcome::Kept(_)), "{by_that_add:?}");
    let refused = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EACCES });
    assert_eq!(ask(4, &closed), refused);

    append(&gone);
    let told = drain_for(&mut watcher, Duration::from_millis(100));
    assert_eq!(told, [(key(1), FsEvent::Changed(ClassSet::CONTENT))]);
}
