//! A slot asked again: [`InotifyWatcher::watch`] on a resource that already holds a watch. The add
//! hands back the slot's own descriptor, the kernel replacing the watch's mask (per `inotify(7)`:
//! "If the pathname referred to by pathname is already being watched, then the existing watch is
//! updated"), and the watch is kept for the new classes. Mirror of `kqueue_rewatch.rs`. Linux only.

// `iter_with_drain`: `buf.drain(..)` is the canonical way to consume a `Vec` while preserving its
// allocation across drain-loop iterations.
#![allow(clippy::iter_with_drain)]
#![cfg(target_os = "linux")]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatcherEvent};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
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

/// Push every [`WatcherEvent::Fs`] in `buf` into `out`. Inotify can emit [`WatcherEvent::Overflow`];
/// ignore it for these tests (we never push the kernel beyond `max_queued_events`).
fn collect_fs(buf: &mut Vec<WatcherEvent>, out: &mut Vec<(ResourceId, FsEvent)>) {
    for ev in buf.drain(..) {
        if let WatcherEvent::Fs { resource, event } = ev {
            out.push((resource, event));
        }
    }
}

/// Drain at least one event matching `pred` or hit `overall` deadline.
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
        collect_fs(&mut buf, &mut out);
        if out.iter().any(&pred) {
            return out;
        }
    }
    out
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
        collect_fs(&mut buf, &mut out);
    }
    out
}

/// Whether `e` is a change in `class`. A real watcher's set holds whatever else the slot's classes
/// caught with it, so a test asks for the class it provoked, not the whole set.
const fn changed_in(e: FsEvent, class: ClassSet) -> bool {
    matches!(e, FsEvent::Changed(classes) if classes.contains(class))
}

/// Re-watch with a widened mask should make new event classes deliverable. Specifically: a
/// CONTENT-only registration filters out a `metadata` change; widening to `CONTENT | METADATA` (a
/// fresh `Watch` op the engine emits when `Resource.events_union` changes) reports it, and a
/// subsequent chmod then fires a `metadata` change.
#[test]
fn rewatch_with_widened_mask_delivers_new_classes() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "initial").unwrap();

    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    // First registration: CONTENT only, so chmod must not fire a `metadata` change.
    let first = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");

    // Drain any pending registration acks / spurious events.
    let _ = drain_for(&mut w, Duration::from_millis(100));

    // chmod — should NOT fire a `metadata` change.
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&path, perms).unwrap();
    let early = drain_for(&mut w, Duration::from_millis(300));
    assert!(
        !early.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA)),
        "CONTENT-only mask must not deliver a metadata change; got {early:?}"
    );

    // Re-register with widened mask. Same path, same resource — the add returns the slot's own wd
    // for the same inode, and the watch is kept for both classes.
    let widened = w.watch(r, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(widened, WatchOutcome::Kept(_)), "{widened:?}");

    // Now chmod fires a `metadata` change.
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o644);
    std::fs::set_permissions(&path, perms).unwrap();
    let post = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA),
        Duration::from_secs(2),
    );
    assert!(
        post.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA)),
        "after re-register with METADATA, chmod should fire a metadata change; got {post:?}"
    );

    drop(w);
}

/// Re-watch with a narrowed mask reports only the classes left: a file watched for `content` and
/// `metadata` is told of a chmod; narrowed to `content`, it is told of a write and not of a chmod.
#[test]
fn rewatch_with_narrowed_mask_drops_classes() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let first = w.watch(r, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let _ = drain_for(&mut w, Duration::from_millis(100));

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pre = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA),
        Duration::from_secs(2),
    );
    assert!(
        pre.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA)),
        "pre-narrow: chmod should fire a metadata change; got {pre:?}"
    );

    let narrowed = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(narrowed, WatchOutcome::Kept(_)), "{narrowed:?}");
    let _ = drain_for(&mut w, Duration::from_millis(100));

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let post = drain_for(&mut w, Duration::from_millis(300));
    assert!(
        !post.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA)),
        "post-narrow: chmod must not fire a metadata change; got {post:?}"
    );

    std::fs::write(&path, "y").unwrap();
    let written = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT),
        Duration::from_secs(2),
    );
    assert!(
        written.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT)),
        "post-narrow: a write should still fire a content change; got {written:?}"
    );
}

/// A watch kept by a re-ask keeps the stat its records are judged against: a `touch` queued before
/// a re-ask that moves its classes is still content when the drain judges it.
#[test]
fn a_touch_queued_before_a_reask_is_judged_against_the_stat_before_it() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "abcd").unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let first = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let _ = drain_for(&mut w, Duration::from_millis(100));

    let then = std::time::SystemTime::UNIX_EPOCH;
    let times = std::fs::FileTimes::new().set_accessed(then).set_modified(then);
    std::fs::File::open(&path).unwrap().set_times(times).unwrap();
    let kept = w.watch(r, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(kept, WatchOutcome::Kept(_)), "{kept:?}");

    let out = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT)),
        "the touch is content: {out:?}"
    );
}

/// change after it (re-watching did not clear the mask).
#[test]
fn rewatch_with_same_mask_preserves_registration() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let first = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let again = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(again, WatchOutcome::Kept(_)), "{again:?}");

    std::fs::write(&path, "y").unwrap();
    let out = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT)),
        "post no-op rewatch, write should still fire a content change; got {out:?}"
    );

    drop(w);
}

/// `unwatch` clears the per-resource cache so a subsequent fresh `watch` re-installs from scratch.
/// Cache-lifecycle invariant.
#[test]
fn unwatch_then_watch_starts_fresh() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let first = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    w.unwatch(r);
    // Fresh watch (per-resource cache repopulated). Observable check: a subsequent write fires a
    // `content` change normally.
    let fresh = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(fresh, WatchOutcome::Placed(_)), "{fresh:?}");

    std::fs::write(&path, "y").unwrap();
    let out = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT)),
        "post unwatch+watch, write should fire a content change; got {out:?}"
    );

    drop(w);
}
