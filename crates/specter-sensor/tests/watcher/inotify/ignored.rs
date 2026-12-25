//! `IN_IGNORED` cleanup — the kernel's per-wd reap signal.
//!
//! Two paths reach a watch's `IN_IGNORED`:
//!
//! 1. **Watcher-initiated** — `unwatch(r)` calls `inotify_rm_watch(wd)`, the kernel queues
//!    `IN_IGNORED` at once, and the watcher reads it on the next drain: it ends the release (the
//!    slot let go of the watch at the unwatch).
//!
//! 2. **Spontaneous** — the kernel reaps the watch because the watched inode was deleted or the
//!    filesystem unmounted. The preceding `IN_DELETE_SELF` / `IN_UNMOUNT` already produced
//!    [`Departure::Removed`] / [`Departure::Revoked`]; this `IN_IGNORED` takes the watch from its
//!    slot.
//!
//! These tests pin the spontaneous-reap path observationally: after a file's inode is destroyed and
//! the watcher drains, a subsequent `watch(r, …)` places a watch anew.
//!
//! The watcher-initiated path is exercised end to end in `inotify::reuse`.
//!
//! After either path the kernel can still queue a record for the wd, past its `IN_IGNORED`, when
//! another task's event on the watched inode races the removal; such a late record is dropped.

use crate::{changed_in, drain_for, drain_until};
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, Watcher, WatcherEvent};
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn delete_self_then_in_ignored_clears_per_resource_state() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("vanishing.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);

    // EMPTY events suffice: `IN_DELETE_SELF` is in the identity floor.
    let first = watcher.watch(resource, &path, ClassSet::EMPTY);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");

    // Delete the file. The kernel queues `IN_DELETE_SELF` then `IN_IGNORED` on the wd in FIFO order.
    std::fs::remove_file(&path).unwrap();

    // Drain the `Removed` event. The drain also reads the `IN_IGNORED`, which takes the watch from
    // the slot.
    drain_until(&mut watcher, |(r, e)| *r == resource && *e == FsEvent::Gone(Departure::Removed))
        .expect("expected Removed before IN_IGNORED cleanup");

    // Recreate the file at the same path and re-watch the same ResourceId: the slot holds no watch,
    // so one is placed anew, and a subsequent write fires a `content` change.
    std::fs::write(&path, "y").unwrap();
    let rewatch = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(
        matches!(rewatch, WatchOutcome::Placed(_)),
        "post-spontaneous-reap watch must succeed via fresh-watch path: {rewatch:?}"
    );

    std::fs::write(&path, "z").unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("post-cleanup watch must deliver a content change");

    drop(watcher);
}

#[test]
fn unwatch_then_redrain_clears_draining_flag() {
    // Watcher-initiated path: `unwatch(resource)` releases the wd, the kernel queues its `IN_IGNORED`
    // at once, and the next drain reads it, ending the release. After it, the same ResourceId is
    // watched again at a fresh path, and its records reach it.
    let temp_dir = TempDir::new().unwrap();
    let path1: Arc<Path> = Arc::from(temp_dir.path().join("a.txt"));
    let path2: Arc<Path> = Arc::from(temp_dir.path().join("b.txt"));
    std::fs::write(&path1, "x").unwrap();
    std::fs::write(&path2, "x").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);

    let first = watcher.watch(resource, &path1, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    watcher.unwatch(resource);

    // Allow the drain loop to consume the `IN_IGNORED` for the prior wd. A small deadline is enough;
    // the kernel queues `IN_IGNORED` synchronously at `rm_watch`.
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    // Fresh watch on a different path: its records reach the slot, none dropped as the released
    // watch's.
    let fresh = watcher.watch(resource, &path2, ClassSet::CONTENT);
    assert!(matches!(fresh, WatchOutcome::Placed(_)), "{fresh:?}");
    std::fs::write(&path2, "y").unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("post-IN_IGNORED-drain re-watch must deliver a content change");

    drop(watcher);
}

/// The kernel's watch of an inode stands while a slot hears by it, and is removed with the last:
/// one let go, or placed on another inode at its name, the old one standing elsewhere. Counted by
/// the kernel's own list.
#[test]
fn the_kernels_watch_goes_with_the_last_slot_that_hears_by_it() {
    let listed = |watcher: &InotifyWatcher| {
        let fdinfo = format!("/proc/self/fdinfo/{}", watcher.as_fd().as_raw_fd());
        let list = std::fs::read_to_string(fdinfo).unwrap();
        list.lines().filter(|line| line.starts_with("inotify ")).count()
    };
    let temp_dir = TempDir::new().unwrap();
    let [first, second, other, aside]: [Arc<Path>; 4] =
        ["first", "second", "other", "aside"].map(|name| Arc::from(temp_dir.path().join(name)));
    std::fs::write(&first, "x").unwrap();
    std::fs::hard_link(&first, &second).unwrap();
    std::fs::write(&other, "y").unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let mut placed = |slot, path| {
        let asked = watcher.watch(slot, path, ClassSet::CONTENT);
        assert!(matches!(asked, WatchOutcome::Placed(_)), "{asked:?}");
        listed(&watcher)
    };
    assert_eq!(placed(key(1), &first), 1);
    assert_eq!(placed(key(2), &second), 1, "one an inode");
    std::fs::rename(&other, &second).unwrap();
    assert_eq!(placed(key(2), &second), 2, "the first slot hears by the old one still");
    std::fs::rename(&first, &aside).unwrap();
    std::fs::hard_link(&second, &first).unwrap();
    assert_eq!(placed(key(1), &first), 1, "no slot does now, though its file stands");
    watcher.unwatch(key(1));
    assert_eq!(listed(&watcher), 1, "the second slot hears by it");
    watcher.unwatch(key(2));
    assert_eq!(listed(&watcher), 0);
}

/// Four threads make and remove files in a directory without pause while its watch is placed and
/// released two hundred times. A record the kernel queues after a release's `IN_IGNORED` reaches
/// the drain as a wd the watcher no longer maps; nothing of the released slot is delivered.
#[test]
fn a_record_queued_after_a_released_watchs_ignored_is_dropped() {
    let temp_dir = TempDir::new().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let churners: Vec<_> = (0..4)
        .map(|thread| {
            let (dir, stop) = (temp_dir.path().to_path_buf(), Arc::clone(&stop));
            std::thread::spawn(move || {
                for index in (0..64).cycle() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let path = dir.join(format!("c{thread}-{index}"));
                    let _ = std::fs::write(&path, "");
                    let _ = std::fs::remove_file(&path);
                }
            })
        })
        .collect();

    let mut watcher = InotifyWatcher::new().unwrap();
    let mut delivered = Vec::new();
    let dir: Arc<Path> = Arc::from(temp_dir.path());
    for number in 1..=200 {
        let resource = key(number);
        let outcome = watcher.watch(resource, &dir, ClassSet::STRUCTURE);
        assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");
        std::thread::sleep(Duration::from_micros(50));
        watcher.unwatch(resource);
        let mut buf = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(2);
        while Instant::now() < deadline {
            watcher.drain_ready(&mut buf).unwrap();
            buf.retain(
                |note| matches!(note, WatcherEvent::Fs { resource: r, .. } if *r == resource),
            );
            delivered.append(&mut buf);
        }
    }
    stop.store(true, Ordering::Relaxed);
    for churner in churners {
        churner.join().unwrap();
    }
    assert!(delivered.is_empty(), "a released slot was delivered {delivered:?}");
}
