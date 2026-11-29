//! A slot asked again: [`KqueueWatcher::watch`] on a resource that already holds a descriptor.
//!
//! The watcher looks at the name first. On the object its descriptor is on, it diffs the cached
//! fflags against the translator's output for the new `(events, kind)` and re-registers via `EV_ADD`
//! when they differ; on another object it places a new watch, and where nothing is it keeps the
//! descriptor it held. macOS / FreeBSD only.

#![cfg(any(target_os = "macos", target_os = "freebsd"))]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher, WatcherEvent};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Build a `mio::Poll` registered on the watcher's kqueue fd. The drain helpers block via the
/// reactor; `drain_ready` is non-blocking by trait.
fn poll_for(w: &KqueueWatcher) -> Poll {
    let poll = Poll::new().expect("mio Poll");
    let raw = w.as_fd().as_raw_fd();
    poll.registry()
        .register(&mut SourceFd(&raw), Token(0), Interest::READABLE)
        .expect("register kqueue fd");
    poll
}

/// Push every [`WatcherEvent::Fs`] in `buf` into `out`; `panic!` on [`WatcherEvent::Overflow`]
/// (kqueue must not emit it under v1).
fn collect_fs(buf: &mut Vec<WatcherEvent>, out: &mut Vec<(ResourceId, FsEvent)>) {
    for ev in buf.drain(..) {
        match ev {
            WatcherEvent::Fs { resource, event } => out.push((resource, event)),
            WatcherEvent::Overflow { scope } => {
                panic!("kqueue must not emit WatcherEvent::Overflow; got scope={scope:?}");
            }
        }
    }
}

/// Drain at least one event matching `pred` or hit `overall` deadline. Spurious wakes drain to
/// `Ok(0)` and the loop re-blocks on the next `poll`.
fn drain_until<F: Fn(&(ResourceId, FsEvent)) -> bool>(
    w: &mut KqueueWatcher, pred: F, overall: Duration,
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

/// Drain every `Fs` event the watcher emits over the next `dur`. Bounded-time drain — the
/// negative-assertion tests below rely on returning the full window's events so callers can
/// `assert!(!.iter() .any(...))`.
fn drain_for(w: &mut KqueueWatcher, dur: Duration) -> Vec<(ResourceId, FsEvent)> {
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
/// fresh `Watch` op the engine emits when `Resource.events_union` changes) must re-register the FD
/// with `NOTE_ATTRIB`, and a subsequent chmod then fires a `metadata` change.
#[test]
fn rewatch_with_widened_mask_delivers_new_classes() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "initial").unwrap();

    let mut w = KqueueWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    // First registration: CONTENT only. NOTE_ATTRIB is NOT installed, so chmod must not fire a
    // metadata change.
    let first = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");

    // Drain any pending registration acks / spurious events.
    let _ = drain_for(&mut w, Duration::from_millis(100));

    // chmod: should NOT fire a metadata change since NOTE_ATTRIB isn't registered.
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&path, perms).unwrap();
    let early = drain_for(&mut w, Duration::from_millis(300));
    assert!(
        !early.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::METADATA)),
        "CONTENT-only mask must not deliver a metadata change; got {early:?}"
    );

    // Re-register with widened mask. Same path, same resource — the watcher takes the re-watch path,
    // diffs cached fflags vs new, and re-registers via EV_ADD with NOTE_ATTRIB now in the mask.
    let widened = w.watch(r, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(widened, WatchOutcome::Kept(_)), "{widened:?}");

    // Now chmod fires a metadata change.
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
/// and a `metadata` change on chmod. Re-registering with `STRUCTURE` only must remove `NOTE_ATTRIB`,
/// so chmod no longer fires.
#[test]
fn rewatch_with_narrowed_mask_drops_classes() {
    let tmp = TempDir::new().unwrap();
    let mut w = KqueueWatcher::new().unwrap();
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

    // Narrow to STRUCTURE only. Re-watch path: re-registers without NOTE_ATTRIB.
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

/// Re-watch with the same mask keeps the watch and registers nothing again: a normal write still
/// fires a `content` change after it (re-watching did not clear the fflags).
#[test]
fn rewatch_with_same_mask_preserves_registration() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new().unwrap();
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

/// `unwatch` clears the per-FD fflags cache so a subsequent fresh `watch` opens a new FD. This is
/// the cache-lifecycle invariant.
#[test]
fn unwatch_then_watch_starts_fresh() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let first = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    w.unwatch(r);
    // Fresh watch (FD reopened, cache repopulated). Observable check: a subsequent write fires a
    // content change normally.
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

/// A slot asked again after its object was replaced at its name is placed on the new object, and
/// lets the old descriptor go: a write to the old object under its new name reaches the slot no more,
/// and one to the new object does.
#[test]
fn a_slot_asked_again_after_its_object_was_replaced_is_placed_on_the_new_one() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("app.log"));
    let rotated = tmp.path().join("app.log.1");
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let WatchOutcome::Placed(old) = w.watch(r, &path, ClassSet::CONTENT) else {
        panic!("a fresh slot is placed");
    };
    std::fs::rename(&path, &rotated).unwrap();
    std::fs::write(&path, "y").unwrap();
    let again = w.watch(r, &path, ClassSet::CONTENT);
    assert!(
        matches!(again, WatchOutcome::Placed(new) if new.fs_id() != old.fs_id()),
        "placed on the new object: {again:?}",
    );

    std::fs::write(&rotated, "z").unwrap();
    let old_object = drain_for(&mut w, Duration::from_millis(300));
    assert!(old_object.is_empty(), "the old descriptor is let go: {old_object:?}");
    std::fs::write(&path, "w").unwrap();
    let new_object = drain_until(
        &mut w,
        |(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT),
        Duration::from_secs(2),
    );
    assert!(
        new_object.iter().any(|(rid, e)| *rid == r && changed_in(*e, ClassSet::CONTENT)),
        "the new object is watched: {new_object:?}",
    );
}

/// A slot asked again where nothing is at its name answers so, and keeps its descriptor: the
/// removal's note, queued on it before the ask, is still drained after it.
#[test]
fn a_slot_asked_where_nothing_is_keeps_its_descriptor() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let first = w.watch(r, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(w.watch(r, &path, ClassSet::CONTENT), WatchOutcome::Vanished);

    let out = drain_until(
        &mut w,
        |(rid, e)| *rid == r && *e == FsEvent::Gone(Departure::Removed),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(rid, e)| *rid == r && *e == FsEvent::Gone(Departure::Removed)),
        "the removal's note is still drained: {out:?}",
    );
}
