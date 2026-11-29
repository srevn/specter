//! Re-registration on mask change — the per-resource `(wd, mask)` cache + the kernel's "replace mask"
//! semantics (per `inotify(7)`: "If the pathname referred to by pathname is already being watched,
//! then the existing watch is updated").
//!
//! These tests exercise [`InotifyWatcher::watch`] on a resource that already holds a watch: the add
//! hands back the slot's own descriptor, the watch is kept, and its mask is the new one. Mirror of
//! `kqueue_rewatch.rs`. Linux only.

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
/// fresh `Watch` op the engine emits when `Resource.events_union` changes) must re-register the wd
/// with `IN_ATTRIB`, and a subsequent chmod then fires a `metadata` change.
#[test]
fn rewatch_with_widened_mask_delivers_new_classes() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "initial").unwrap();

    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    // First registration: CONTENT only. `IN_ATTRIB` is not installed, so chmod must not fire a
    // `metadata` change.
    let first = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");

    // Drain any pending registration acks / spurious events.
    let _ = drain_for(&mut w, Duration::from_millis(100));

    // chmod — should NOT fire a `metadata` change since `IN_ATTRIB` isn't registered.
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&path, perms).unwrap();
    let early = drain_for(&mut w, Duration::from_millis(300));
    assert!(
        !early.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA)),
        "CONTENT-only mask must not deliver a metadata change; got {early:?}"
    );

    // Re-register with widened mask. Same path, same resource — the watcher takes the re-watch path,
    // diffs cached mask vs new, and re-registers via `inotify_add_watch` with `IN_ATTRIB` now in
    // the mask. The kernel's "replace mask" semantics return the same wd for the same inode, so
    // `wd == prior.wd` and the inode-swap branch does not fire.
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

/// Re-watch with a narrowed mask should drop classes from the registration. Specifically: an initial
/// `STRUCTURE | METADATA` registration on a Dir delivers both a `structure` change on child write
/// and a `metadata` change on chmod. Re-registering with `STRUCTURE` only must remove `IN_ATTRIB`,
/// so chmod no longer fires.
#[test]
fn rewatch_with_narrowed_mask_drops_classes() {
    let tmp = TempDir::new().unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    // First: STRUCTURE | METADATA on the dir.
    let dir: Arc<Path> = Arc::from(tmp.path());
    let first = w.watch(r, &dir, ClassSet::STRUCTURE | ClassSet::METADATA);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let _ = drain_for(&mut w, Duration::from_millis(100));

    // Verify METADATA is currently registered: chmod fires.
    let mut perms = std::fs::metadata(tmp.path()).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(tmp.path(), perms).unwrap();
    let pre = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA),
        Duration::from_secs(2),
    );
    assert!(
        pre.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA)),
        "pre-narrow: chmod should fire a metadata change; got {pre:?}"
    );

    // Narrow to STRUCTURE only. Re-watch path: re-registers without `IN_ATTRIB`.
    let narrowed = w.watch(r, &dir, ClassSet::STRUCTURE);
    assert!(matches!(narrowed, WatchOutcome::Kept(_)), "{narrowed:?}");
    let _ = drain_for(&mut w, Duration::from_millis(100));

    // chmod again — must NOT fire a metadata change anymore.
    let mut perms = std::fs::metadata(tmp.path()).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(tmp.path(), perms).unwrap();
    let post = drain_for(&mut w, Duration::from_millis(300));
    assert!(
        !post.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA)),
        "post-narrow: METADATA dropped, chmod must not fire a metadata change; got {post:?}"
    );

    // STRUCTURE still works — child write fires a structure change.
    std::fs::write(tmp.path().join("child.txt"), "x").unwrap();
    let post_struct = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::STRUCTURE),
        Duration::from_secs(2),
    );
    assert!(
        post_struct.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::STRUCTURE)),
        "post-narrow: STRUCTURE still active, child write should fire a structure change; got {post_struct:?}"
    );

    drop(w);
}

/// Re-watch with the same mask keeps the watch as it was: a normal write still fires a `content`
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
