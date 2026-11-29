//! `IN_IGNORED` cleanup — the kernel's per-wd reap signal.
//!
//! Two paths reach the cleanup branch in [`InotifyWatcher::drain_ready`]:
//!
//! 1. **Watcher-initiated** — `unwatch(r)` calls `inotify_rm_watch(wd)`, the kernel queues
//!    `IN_IGNORED` synchronously, and the watcher consumes it on the next drain. The wd is in
//!    `draining_wds`; the `IN_IGNORED` arm clears the flag (per-resource state was already cleared
//!    at unwatch time).
//!
//! 2. **Spontaneous** — the kernel reaps the watch because the watched inode was deleted or the
//!    filesystem unmounted. The preceding `IN_DELETE_SELF` / `IN_UNMOUNT` already produced
//!    [`FsEvent::Removed`] / [`FsEvent::Revoked`]; this `IN_IGNORED` cleans the watcher's
//!    per-resource maps so a future kernel-side wd reuse can't mis-attribute through a stale
//!    `by_wd[wd]`.
//!
//! These tests pin the spontaneous-reap path observationally: after a file's inode is destroyed and
//! the watcher drains, a subsequent `watch(r, …)` succeeds — a stale `by_resource[r]` entry would
//! have routed through the re-watch path with potentially stale state.
//!
//! Mirror-style coverage of the watcher-initiated path lives in `inotify_wd_reuse.rs`, which
//! exercises the same draining-flag lifecycle through its end-to-end re-attribution invariant.
//!
//! After either path the kernel can still queue a record for the wd, past its `IN_IGNORED`, when
//! another task's event on the watched inode races the removal; such a late record is dropped.

#![allow(clippy::iter_with_drain)]
#![cfg(target_os = "linux")]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, FsEvent, ResourceId, WatchOutcome};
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

    // Drain the `Removed` event. The drain loop also consumes the `IN_IGNORED` (case 2 in
    // `drain_ready`), which clears the `by_resource[r]` entry and removes the wd from `by_wd`.
    let out =
        drain_until(&mut w, |(rid, e)| *rid == r && *e == FsEvent::Removed, Duration::from_secs(2));
    assert!(
        out.iter().any(|(rid, e)| *rid == r && *e == FsEvent::Removed),
        "expected Removed before IN_IGNORED cleanup; got {out:?}"
    );

    // Recreate the file at the same path and re-watch the same ResourceId. With the spontaneous-reap
    // cleanup, this goes through the fresh-watch path (no entry in `by_resource[r]`) and installs
    // anew. A subsequent write must fire `ContentChanged`, proving the cleanup left no stale state
    // behind.
    std::fs::write(&path, "y").unwrap();
    let rewatch = w.watch(r, &path, ClassSet::CONTENT);
    assert!(
        matches!(rewatch, WatchOutcome::Placed(_)),
        "post-spontaneous-reap watch must succeed via fresh-watch path: {rewatch:?}"
    );

    std::fs::write(&path, "z").unwrap();
    let post = drain_until(
        &mut w,
        |(rid, e)| *rid == r && *e == FsEvent::ContentChanged,
        Duration::from_secs(2),
    );
    assert!(
        post.iter().any(|(rid, e)| *rid == r && *e == FsEvent::ContentChanged),
        "post-cleanup watch must deliver ContentChanged; got {post:?}"
    );

    drop(w);
}

#[test]
fn unwatch_then_redrain_clears_draining_flag() {
    // Watcher-initiated path: `unwatch(r)` marks the wd as draining and calls `rm_watch`. The kernel
    // queues `IN_IGNORED` synchronously; the next drain consumes it and clears `draining_wds[wd]`.
    // We can't observe `draining_wds` directly from outside the crate, so we test the behavioral
    // equivalent: after the drain, the same ResourceId can be watched again at a fresh path without
    // conflict.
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

    // Fresh watch on a different path. If draining state had leaked, the new wd would land in
    // `draining_wds` (silently dropping its events). This watch + write + drain proves the flag was
    // cleared.
    let fresh = w.watch(r, &p2, ClassSet::CONTENT);
    assert!(matches!(fresh, WatchOutcome::Placed(_)), "{fresh:?}");
    std::fs::write(&p2, "y").unwrap();
    let out = drain_until(
        &mut w,
        |(rid, e)| *rid == r && *e == FsEvent::ContentChanged,
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(rid, e)| *rid == r && *e == FsEvent::ContentChanged),
        "post-IN_IGNORED-drain re-watch must deliver ContentChanged; got {out:?}"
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
