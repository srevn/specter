//! A slot asked again: [`InotifyWatcher::watch`] on a resource that already holds a watch. The add
//! hands back the slot's own descriptor, the kernel replacing the watch's mask (per `inotify(7)`:
//! "If the pathname referred to by pathname is already being watched, then the existing watch is
//! updated"), and the watch is kept for the new classes.

use crate::{changed_in, drain_for, drain_until};
use specter_core::testkit::key;
use specter_core::{ClassSet, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

/// Re-watch with a widened mask should make new event classes deliverable. Specifically: a
/// CONTENT-only registration filters out a `metadata` change; widening to `CONTENT | METADATA` (a
/// fresh `Watch` op the engine emits when `Resource.events_union` changes) reports it, and a
/// subsequent chmod then fires a `metadata` change.
#[test]
fn rewatch_with_widened_mask_delivers_new_classes() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "initial").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);

    // First registration: CONTENT only, so chmod must not fire a `metadata` change.
    let first = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");

    // Drain any pending registration acks / spurious events.
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    // chmod — should NOT fire a `metadata` change.
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(&path, permissions).unwrap();
    let early = drain_for(&mut watcher, Duration::from_millis(300));
    assert!(
        !early.iter().any(|(r, e)| *r == resource && changed_in(*e, ClassSet::METADATA)),
        "CONTENT-only mask must not deliver a metadata change; got {early:?}"
    );

    // Re-register with widened mask. Same path, same resource — the add returns the slot's own wd
    // for the same inode, and the watch is kept for both classes.
    let widened = watcher.watch(resource, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(widened, WatchOutcome::Kept(_)), "{widened:?}");

    // Now chmod fires a `metadata` change.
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
    let mut watcher = InotifyWatcher::new().unwrap();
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

/// A watch kept by a re-ask keeps the stat its records are judged against: a `touch` queued before
/// a re-ask that moves its classes is still content when the drain judges it.
#[test]
fn a_touch_queued_before_a_reask_is_judged_against_the_stat_before_it() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "abcd").unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);

    let first = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    let then = std::time::SystemTime::UNIX_EPOCH;
    let times = std::fs::FileTimes::new().set_accessed(then).set_modified(then);
    std::fs::File::open(&path).unwrap().set_times(times).unwrap();
    let kept = watcher.watch(resource, &path, ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(kept, WatchOutcome::Kept(_)), "{kept:?}");

    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("the touch is content");
}

/// Re-watch with the same mask keeps the watch: a normal write still fires a `content` change after
/// it (re-watching did not clear the mask).
#[test]
fn rewatch_with_same_mask_preserves_registration() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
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

/// `unwatch` clears the per-resource cache so a subsequent fresh `watch` re-installs from scratch.
/// Cache-lifecycle invariant.
#[test]
fn unwatch_then_watch_starts_fresh() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);

    let first = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    watcher.unwatch(resource);
    // Fresh watch (per-resource cache repopulated). Observable check: a subsequent write fires a
    // `content` change normally.
    let fresh = watcher.watch(resource, &path, ClassSet::CONTENT);
    assert!(matches!(fresh, WatchOutcome::Placed(_)), "{fresh:?}");

    std::fs::write(&path, "y").unwrap();
    drain_until(&mut watcher, |(r, e)| *r == resource && changed_in(*e, ClassSet::CONTENT))
        .expect("post unwatch+watch, write should fire a content change");

    drop(watcher);
}
