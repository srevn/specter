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
//! The watcher-initiated path is exercised end to end in `inotify_wd_reuse.rs`.
//!
//! After either path the kernel can still queue a record for the wd, past its `IN_IGNORED`, when
//! another task's event on the watched inode races the removal; such a late record is dropped.

#![allow(clippy::iter_with_drain)]
#![cfg(target_os = "linux")]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatcherEvent};
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Build a `mio::Poll` registered on the watcher's inotify fd. The helper centralises the "register
/// `as_fd()` for READABLE" boilerplate the drain loops below share — `drain_ready` is non-blocking
/// by trait, so the caller blocks via the reactor.
fn poll_for(w: &InotifyWatcher) -> Poll {
    let poll = Poll::new().expect("mio Poll");
    let raw = w.as_fd().as_raw_fd();
    poll.registry()
        .register(&mut SourceFd(&raw), Token(0), Interest::READABLE)
        .expect("register inotify fd");
    poll
}

fn drain_until<F: Fn(&(ResourceId, FsEvent)) -> bool>(
    w: &mut InotifyWatcher, pred: F, overall: Duration,
) -> Vec<(ResourceId, FsEvent)> {
    let deadline = Instant::now() + overall;
    let mut poll = poll_for(w);
    let mut events = Events::with_capacity(8);
    let mut buf: Vec<WatcherEvent> = Vec::new();
    let mut out: Vec<(ResourceId, FsEvent)> = Vec::new();
    while Instant::now() < deadline {
        let timeout = (deadline - Instant::now()).min(Duration::from_millis(50));
        if poll.poll(&mut events, Some(timeout)).is_err() {
            break;
        }
        buf.clear();
        if w.drain_ready(&mut buf).is_err() {
            break;
        }
        for ev in buf.drain(..) {
            if let WatcherEvent::Fs { resource, event } = ev {
                out.push((resource, event));
            }
        }
        if out.iter().any(&pred) {
            return out;
        }
    }
    out
}

/// Drain whatever the watcher emits for `dur`. Used by tests that want to flush the queue without
/// asserting on a specific event.
fn drain_for(w: &mut InotifyWatcher, dur: Duration) {
    let deadline = Instant::now() + dur;
    let mut poll = poll_for(w);
    let mut events = Events::with_capacity(8);
    let mut buf: Vec<WatcherEvent> = Vec::new();
    while Instant::now() < deadline {
        let timeout = (deadline - Instant::now()).min(Duration::from_millis(50));
        if poll.poll(&mut events, Some(timeout)).is_err() {
            break;
        }
        if w.drain_ready(&mut buf).is_err() {
            break;
        }
        buf.clear();
    }
}

/// Whether `e` is a change in `class`. A real watcher's set holds whatever else the slot's classes
/// caught with it, so a test asks for the class it provoked, not the whole set.
const fn changed_in(e: FsEvent, class: ClassSet) -> bool {
    matches!(e, FsEvent::Changed(classes) if classes.contains(class))
}

#[test]
fn delete_self_then_in_ignored_clears_per_resource_state() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("vanishing.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    // EMPTY events suffice: `IN_DELETE_SELF` is in the identity floor.
    let first = w.watch(r, &path, ClassSet::EMPTY);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");

    // Delete the file. The kernel queues `IN_DELETE_SELF` then `IN_IGNORED` on the wd in FIFO order.
    std::fs::remove_file(&path).unwrap();

    // Drain the `Removed` event. The drain also reads the `IN_IGNORED`, which takes the watch from
    // the slot.
    let out = drain_until(
        &mut w,
        |(rid, e)| *rid == r && *e == FsEvent::Gone(Departure::Removed),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(rid, e)| *rid == r && *e == FsEvent::Gone(Departure::Removed)),
        "expected Removed before IN_IGNORED cleanup; got {out:?}"
    );

    // Recreate the file at the same path and re-watch the same ResourceId: the slot holds no watch,
    // so one is placed anew, and a subsequent write fires a `content` change.
    std::fs::write(&path, "y").unwrap();
    let rewatch = w.watch(r, &path, ClassSet::CONTENT);
    assert!(
        matches!(rewatch, WatchOutcome::Placed(_)),
        "post-spontaneous-reap watch must succeed via fresh-watch path: {rewatch:?}"
    );

    std::fs::write(&path, "z").unwrap();
    let post = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT),
        Duration::from_secs(2),
    );
    assert!(
        post.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT)),
        "post-cleanup watch must deliver a content change; got {post:?}"
    );

    drop(w);
}

#[test]
fn unwatch_then_redrain_clears_draining_flag() {
    // Watcher-initiated path: `unwatch(r)` releases the wd, the kernel queues its `IN_IGNORED` at
    // once, and the next drain reads it, ending the release. After it, the same ResourceId is watched
    // again at a fresh path, and its records reach it.
    let tmp = TempDir::new().unwrap();
    let p1: Arc<Path> = Arc::from(tmp.path().join("a.txt"));
    let p2: Arc<Path> = Arc::from(tmp.path().join("b.txt"));
    std::fs::write(&p1, "x").unwrap();
    std::fs::write(&p2, "x").unwrap();

    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let first = w.watch(r, &p1, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    w.unwatch(r);

    // Allow the drain loop to consume the `IN_IGNORED` for the prior wd. A small deadline is enough;
    // the kernel queues `IN_IGNORED` synchronously at `rm_watch`.
    drain_for(&mut w, Duration::from_millis(100));

    // Fresh watch on a different path: its records reach the slot, none dropped as the released
    // watch's.
    let fresh = w.watch(r, &p2, ClassSet::CONTENT);
    assert!(matches!(fresh, WatchOutcome::Placed(_)), "{fresh:?}");
    std::fs::write(&p2, "y").unwrap();
    let out = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT)),
        "post-IN_IGNORED-drain re-watch must deliver a content change; got {out:?}"
    );

    drop(w);
}

/// Four threads make and remove files in a directory without pause while its watch is placed and
/// released two hundred times. A record the kernel queues after a release's `IN_IGNORED` reaches
/// the drain as a wd the watcher no longer maps; nothing of the released slot is delivered.
#[test]
fn a_record_queued_after_a_released_watchs_ignored_is_dropped() {
    let tmp = TempDir::new().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let churners: Vec<_> = (0..4)
        .map(|thread| {
            let (dir, stop) = (tmp.path().to_path_buf(), Arc::clone(&stop));
            std::thread::spawn(move || {
                for n in (0..64).cycle() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let path = dir.join(format!("c{thread}-{n}"));
                    let _ = std::fs::write(&path, "");
                    let _ = std::fs::remove_file(&path);
                }
            })
        })
        .collect();

    let mut w = InotifyWatcher::new().unwrap();
    let mut slots = SlotMap::<ResourceId, ()>::with_key();
    let mut delivered = Vec::new();
    let dir: Arc<Path> = Arc::from(tmp.path());
    for _ in 0..200 {
        let r = slots.insert(());
        let outcome = w.watch(r, &dir, ClassSet::STRUCTURE);
        assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");
        std::thread::sleep(Duration::from_micros(50));
        w.unwatch(r);
        let mut buf = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(2);
        while Instant::now() < deadline {
            w.drain_ready(&mut buf).unwrap();
            delivered.extend(buf.drain(..).filter(
                |note| matches!(note, WatcherEvent::Fs { resource, .. } if *resource == r),
            ));
        }
    }
    stop.store(true, Ordering::Relaxed);
    for churner in churners {
        churner.join().unwrap();
    }
    assert!(delivered.is_empty(), "a released slot was delivered {delivered:?}");
}
