//! A slot asked again: [`KqueueWatcher::watch`] on a resource that already holds a descriptor.
//!
//! The watcher looks at the name first. On the object its descriptor is on, it keeps the watch for
//! the new classes, registered again via `EV_ADD` where their flags differ from the old ones'; on
//! another object it places a new watch; where nothing is, it keeps the descriptor it held.

use crate::{changed_in, drain_for, drain_until};
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

/// Re-watch with a widened mask should make new event classes deliverable. Specifically: a
/// CONTENT-only registration filters out a `metadata` change; widening to `CONTENT | METADATA` (a
/// fresh `Watch` op the engine emits when `Resource.events_union` changes) must re-register the FD
/// with `NOTE_ATTRIB`, and a subsequent chmod then fires a `metadata` change.
#[test]
fn rewatch_with_widened_mask_delivers_new_classes() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "initial").unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);

    // First registration: CONTENT only. NOTE_ATTRIB is NOT installed, so chmod must not fire a
    // metadata change.
    let first = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");

    // Drain any pending registration acks / spurious events.
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    // chmod: should NOT fire a metadata change since NOTE_ATTRIB isn't registered.
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(&path, permissions).unwrap();
    let early = drain_for(&mut watcher, Duration::from_millis(300));
    assert!(
        !early.iter().any(|(r, e)| *r == resource && changed_in(*e, ClassSet::METADATA)),
        "CONTENT-only mask must not deliver a metadata change; got {early:?}"
    );

    // Re-register with widened mask. Same path, same resource — the watcher takes the re-watch path,
    // diffs cached fflags vs new, and re-registers via EV_ADD with NOTE_ATTRIB now in the mask.
    let widened = watcher.watch(resource, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(widened, WatchOutcome::Kept(_)), "{widened:?}");

    // Now chmod fires a metadata change.
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o644);
    std::fs::set_permissions(&path, permissions).unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::METADATA))
        .expect("after re-register with METADATA, chmod should fire a metadata change");

    drop(watcher);
}

/// Re-watch with a narrowed mask reports only the classes left: a file watched for `content` and
/// `metadata` is told of a chmod; narrowed to `content`, it is told of a write and not of a chmod.
#[test]
fn rewatch_with_narrowed_mask_drops_classes() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);

    let first = watcher.watch(resource, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::METADATA))
        .expect("pre-narrow: chmod should fire a metadata change");

    let narrowed = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(narrowed, WatchOutcome::Kept(_)), "{narrowed:?}");
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let changes = drain_for(&mut watcher, Duration::from_millis(300));
    assert!(
        !changes.iter().any(|(r, e)| *r == resource && changed_in(*e, ClassSet::METADATA)),
        "post-narrow: chmod must not fire a metadata change; got {changes:?}"
    );

    std::fs::write(&path, "y").unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("post-narrow: a write should still fire a content change");
}

/// A watch kept by a re-ask keeps the stat its notes are judged against: a truncation queued before
/// a re-ask that moves its flags is still content when the drain judges it.
#[test]
fn a_truncation_queued_before_a_reask_is_judged_against_the_stat_before_it() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "abcd").unwrap();
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);

    let first = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(0).unwrap();
    let kept = watcher.watch(resource, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(kept, WatchOutcome::Kept(_)), "{kept:?}");

    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("the truncation is content");
}

/// Re-watch with the same mask keeps the watch and registers nothing again: a normal write still
/// fires a `content` change after it (re-watching did not clear the fflags).
#[test]
fn rewatch_with_same_mask_preserves_registration() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);

    let first = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let again = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(again, WatchOutcome::Kept(_)), "{again:?}");

    std::fs::write(&path, "y").unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("post no-op rewatch, write should still fire a content change");

    drop(watcher);
}

/// `unwatch` clears the per-FD fflags cache so a subsequent fresh `watch` opens a new FD. This is
/// the cache-lifecycle invariant.
#[test]
fn unwatch_then_watch_starts_fresh() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);

    let first = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    watcher.unwatch(resource);
    // Fresh watch (FD reopened, cache repopulated). Observable check: a subsequent write fires a
    // content change normally.
    let fresh = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(fresh, WatchOutcome::Placed(_)), "{fresh:?}");

    std::fs::write(&path, "y").unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("post unwatch+watch, write should fire a content change");

    drop(watcher);
}

/// A slot asked again after its object was replaced at its name is placed on the new object, and
/// lets the old descriptor go: a write to the old object under its new name reaches the slot no more,
/// and one to the new object does.
#[test]
fn a_slot_asked_again_after_its_object_was_replaced_is_placed_on_the_new_one() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("app.log"));
    let rotated = temp_dir.path().join("app.log.1");
    std::fs::write(&path, "x").unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);

    let WatchOutcome::Placed(old) = watcher.watch(resource, &path, ClassSet::CONTENT) else {
        panic!("a fresh slot is placed");
    };
    std::fs::rename(&path, &rotated).unwrap();
    std::fs::write(&path, "y").unwrap();
    let again = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(
        matches!(again, WatchOutcome::Placed(new) if new.fs_id() != old.fs_id()),
        "placed on the new object: {again:?}",
    );

    std::fs::write(&rotated, "z").unwrap();
    let old_object = drain_for(&mut watcher, Duration::from_millis(300));
    assert!(old_object.is_empty(), "the old descriptor is let go: {old_object:?}");
    std::fs::write(&path, "w").unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("the new object is watched");
}

/// A slot asked again where nothing is at its name answers so, and keeps its descriptor: the
/// removal's note, queued on it before the ask, is still drained after it.
#[test]
fn a_slot_asked_where_nothing_is_keeps_its_descriptor() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);

    let first = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(watcher.watch(resource, &path, ClassSet::CONTENT), WatchOutcome::Vanished);

    drain_until(&mut watcher, |(r, e)| *r == resource && *e == FsEvent::Gone(Departure::Removed))
        .expect("the removal's note is still drained");
}
