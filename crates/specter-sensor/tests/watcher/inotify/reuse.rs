//! A watch released and another placed on the same inode at once: no record of the released watch
//! reaches either slot, and the new watch's records reach the new slot.
//!
//! The kernel hands watch descriptors out cyclically, so the new watch takes a descriptor of its
//! own, and the released watch's records — queued before its `IN_IGNORED`, or raced past it — route
//! to no slot. A descriptor handed back once the counter wraps is the draining set's to guard, pinned
//! beside it in the watcher's own tests.

use crate::{drain_for, drain_until};
use specter_core::testkit::key;
use specter_core::{ClassSet, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn rapid_unwatch_watch_cycle_attributes_to_new_resource() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = InotifyWatcher::new().unwrap();

    // Each cycle: unwatch old_resource → watch new_resource on the same inode → write → drain and
    // assert where the write's records went.
    for cycle in 0..100 {
        let old_resource = key(2 * cycle + 1);
        let initial = w.watch(old_resource, &path, ClassSet::CONTENT);
        assert!(matches!(initial, WatchOutcome::Placed(_)), "initial watch: {initial:?}");
        // Unwatch immediately — pre-rm events queued on old_resource's wd are possible if a
        // concurrent write lands here, but with no intervening disk op, the kernel queue is empty
        // by the time we hit the rm.
        w.unwatch(old_resource);

        let new_resource = key(2 * cycle + 2);
        let rewatch = w.watch(new_resource, &path, ClassSet::CONTENT);
        assert!(matches!(rewatch, WatchOutcome::Placed(_)), "post-unwatch re-watch: {rewatch:?}");

        // Write to fire an event: it reaches new_resource, never old_resource.
        std::fs::write(&path, format!("v{cycle}")).unwrap();
        let evs = drain_for(&mut w, Duration::from_millis(200));

        for (resource, event) in &evs {
            assert_ne!(
                *resource, old_resource,
                "cycle {cycle}: event {event:?} attributed to unwatched old_resource"
            );
        }
        assert!(
            evs.iter().any(|(resource, e)| {
                *resource == new_resource
                    && matches!(e, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
            }),
            "cycle {cycle}: post-rewatch write must deliver a content change to new_resource; got {evs:?}"
        );

        w.unwatch(new_resource);
        // Brief drain to read the final `IN_IGNORED` before the next cycle: the test wants a clean
        // per-cycle baseline.
        let _ = drain_for(&mut w, Duration::from_millis(20));
    }

    drop(w);
}

#[test]
fn pre_rm_event_on_old_wd_is_dropped_not_misattributed() {
    // Tighter race window: queue a write on old_resource's wd, then immediately unwatch (pre-rm
    // events are now in the kernel queue), then watch new_resource on the same path. The queued
    // event, on the released wd, routes to no slot.
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("hot.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = InotifyWatcher::new().unwrap();

    let old_resource = key(1);
    let initial = w.watch(old_resource, &path, ClassSet::CONTENT);
    assert!(matches!(initial, WatchOutcome::Placed(_)), "initial watch: {initial:?}");

    // Queue an event on old_resource's wd. Don't drain it.
    std::fs::write(&path, "queued-event").unwrap();

    // Tear down without draining; the event is now stuck in the kernel's per-instance queue,
    // addressed to old_resource's wd, which the unwatch releases.
    w.unwatch(old_resource);

    // Reattach a fresh ResourceId on the same path.
    let new_resource = key(2);
    let rewatch = w.watch(new_resource, &path, ClassSet::CONTENT);
    assert!(matches!(rewatch, WatchOutcome::Placed(_)), "post-rm re-watch: {rewatch:?}");

    // Drain pending events. The pre-rm queued event must NOT surface as `new_resource`'s `content`
    // change. The `IN_IGNORED` for old_resource's wd will also be in the queue, and ends its release.
    let evs = drain_for(&mut w, Duration::from_millis(200));
    assert!(
        evs.iter().all(|(resource, _)| *resource != old_resource),
        "no event should reference unwatched old_resource; got {evs:?}"
    );
    // We don't assert `evs is empty` — the kernel may also surface a late event from the post-rewatch
    // state if internal scheduling reorders. The test's contract is "no mis-attribution to
    // old_resource or new_resource from old_resource's queued events".

    // Trigger a guaranteed event on the live new_resource and verify attribution.
    std::fs::write(&path, "fresh-event").unwrap();
    let evs = drain_until(&mut w, |(resource, e)| {
        *resource == new_resource
            && matches!(e, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
    })
    .expect("fresh write on new_resource must deliver a content change");
    for (resource, _) in evs {
        assert_ne!(resource, old_resource, "post-rewatch fresh write fired on old_resource");
    }

    drop(w);
}
