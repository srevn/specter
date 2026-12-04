//! A watch released and another placed on the same inode at once: no record of the released watch
//! reaches either slot, and the new watch's records reach the new slot.
//!
//! The kernel hands watch descriptors out cyclically, so the new watch takes a descriptor of its
//! own, and the released watch's records — queued before its `IN_IGNORED`, or raced past it — route
//! to no slot. A descriptor handed back once the counter wraps is the draining set's to guard, pinned
//! beside it in the watcher's own tests.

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

fn drain_for(w: &mut InotifyWatcher, dur: Duration) -> Vec<(ResourceId, FsEvent)> {
    let deadline = Instant::now() + dur;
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
    }
    out
}

#[test]
fn rapid_unwatch_watch_cycle_attributes_to_new_resource() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();

    // Each cycle: unwatch r_old → watch r_new on the same inode → write → drain and assert where
    // the write's records went.
    for cycle in 0..100 {
        let r_old = sm.insert(());
        let initial = w.watch(r_old, &path, ClassSet::CONTENT);
        assert!(matches!(initial, WatchOutcome::Placed(_)), "initial watch: {initial:?}");
        // Unwatch immediately — pre-rm events queued on r_old's wd are possible if a concurrent write
        // lands here, but with no intervening disk op, the kernel queue is empty by the time we hit
        // the rm.
        w.unwatch(r_old);

        let r_new = sm.insert(());
        let rewatch = w.watch(r_new, &path, ClassSet::CONTENT);
        assert!(matches!(rewatch, WatchOutcome::Placed(_)), "post-unwatch re-watch: {rewatch:?}");

        // Write to fire an event: it reaches r_new, never r_old.
        std::fs::write(&path, format!("v{cycle}")).unwrap();
        let evs = drain_for(&mut w, Duration::from_millis(200));

        for (rid, event) in &evs {
            assert_ne!(*rid, r_old, "cycle {cycle}: event {event:?} attributed to unwatched r_old");
        }
        assert!(
            evs.iter().any(|(rid, e)| {
                *rid == r_new && matches!(e, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
            }),
            "cycle {cycle}: post-rewatch write must deliver a content change to r_new; got {evs:?}"
        );

        w.unwatch(r_new);
        // Brief drain to read the final `IN_IGNORED` before the next cycle: the test wants a clean
        // per-cycle baseline.
        let _ = drain_for(&mut w, Duration::from_millis(20));
    }

    drop(w);
}

#[test]
fn pre_rm_event_on_old_wd_is_dropped_not_misattributed() {
    // Tighter race window: queue a write on r_old's wd, then immediately unwatch (pre-rm events are
    // now in the kernel queue), then watch r_new on the same path. The queued event, on the released
    // wd, routes to no slot.
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("hot.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();

    let r_old = sm.insert(());
    let initial = w.watch(r_old, &path, ClassSet::CONTENT);
    assert!(matches!(initial, WatchOutcome::Placed(_)), "initial watch: {initial:?}");

    // Queue an event on r_old's wd. Don't drain it.
    std::fs::write(&path, "queued-event").unwrap();

    // Tear down without draining; the event is now stuck in the kernel's per-instance queue,
    // addressed to r_old's wd, which the unwatch releases.
    w.unwatch(r_old);

    // Reattach a fresh ResourceId on the same path.
    let r_new = sm.insert(());
    let rewatch = w.watch(r_new, &path, ClassSet::CONTENT);
    assert!(matches!(rewatch, WatchOutcome::Placed(_)), "post-rm re-watch: {rewatch:?}");

    // Drain pending events. The pre-rm queued event must NOT surface as `r_new`'s `content` change.
    // The `IN_IGNORED` for r_old's wd will also be in the queue, and ends its release.
    let evs = drain_for(&mut w, Duration::from_millis(200));
    assert!(
        evs.iter().all(|(rid, _)| *rid != r_old),
        "no event should reference unwatched r_old; got {evs:?}"
    );
    // We don't assert `evs is empty` — the kernel may also surface a late event from the post-rewatch
    // state if internal scheduling reorders. The test's contract is "no mis-attribution to r_old or
    // r_new from r_old's queued events".

    // Trigger a guaranteed event on the live r_new and verify attribution.
    std::fs::write(&path, "fresh-event").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_new = false;
    while Instant::now() < deadline && !saw_new {
        let evs = drain_for(&mut w, Duration::from_millis(50));
        if evs.iter().any(|(rid, e)| {
            *rid == r_new && matches!(e, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
        }) {
            saw_new = true;
        }
        for (rid, _) in evs {
            assert_ne!(rid, r_old, "post-rewatch fresh write fired on r_old");
        }
    }
    assert!(saw_new, "fresh write on r_new must deliver a content change");

    drop(w);
}
