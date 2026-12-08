//! Real-fs round-trip on Linux inotify. Each test installs one watch, performs one filesystem
//! operation, and asserts that the corresponding [`FsEvent`] arrives at [`FsWatcher::drain_ready`].
//!
//! Each test passes the minimum [`ClassSet`] needed to fire the event it asserts on (identity floor +
//! class-aware mapping):
//! - Terminal events ([`Departure::Removed`], [`Departure::Renamed`]) work with [`ClassSet::EMPTY`]
//!   because `IDENTITY_FLOOR = IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT` is OR-ed onto every
//!   registration.
//! - A `structure` change on a Dir needs [`ClassSet::STRUCTURE`].
//! - A `content` change on a File needs [`ClassSet::CONTENT`].
//! - A `metadata` change needs [`ClassSet::METADATA`].

use crate::{changed_in, drain_for, drain_until};
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatchFailure};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn watch_dir_observes_structure_changed_on_create() {
    let temp_dir = TempDir::new().unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let dir_resource = key(1);

    let dir: Arc<Path> = Arc::from(temp_dir.path());
    let outcome = watcher.watch(dir_resource, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir ok: {outcome:?}");

    std::fs::write(temp_dir.path().join("foo.c"), "x").unwrap();

    drain_until(&mut watcher, |(resource, event)| {
        *resource == dir_resource && changed_in(*event, ClassSet::STRUCTURE)
    })
    .expect("expected a structure change on dir");

    drop(watcher);
}

#[test]
fn watch_file_observes_content_changed_on_write() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "initial").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let file_resource = key(1);
    let outcome = watcher.watch(file_resource, &path, ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch file ok: {outcome:?}");

    std::fs::write(&path, "updated more bytes here").unwrap();

    drain_until(&mut watcher, |(resource, event)| {
        *resource == file_resource && changed_in(*event, ClassSet::CONTENT)
    })
    .expect("expected a content change on file");

    drop(watcher);
}

#[test]
fn watch_file_observes_removed_on_unlink() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("doomed.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let file_resource = key(1);
    // EMPTY events suffice: IN_DELETE_SELF is in the identity floor.
    let outcome = watcher.watch(file_resource, &path, ClassSet::EMPTY);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch file ok: {outcome:?}");

    std::fs::remove_file(&path).unwrap();

    drain_until(&mut watcher, |(resource, event)| {
        *resource == file_resource && *event == FsEvent::Gone(Departure::Removed)
    })
    .expect("expected Removed on file");

    drop(watcher);
}

#[test]
fn watch_file_observes_renamed_on_rename() {
    let temp_dir = TempDir::new().unwrap();
    let src: Arc<Path> = Arc::from(temp_dir.path().join("src.txt"));
    let dst = temp_dir.path().join("dst.txt");
    std::fs::write(&src, "x").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let file_resource = key(1);
    // EMPTY events suffice: IN_MOVE_SELF is in the identity floor.
    let outcome = watcher.watch(file_resource, &src, ClassSet::EMPTY);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    std::fs::rename(&src, &dst).unwrap();

    drain_until(&mut watcher, |(resource, event)| {
        *resource == file_resource && *event == FsEvent::Gone(Departure::Renamed)
    })
    .expect("expected Renamed on file");

    drop(watcher);
}

#[test]
fn watch_file_observes_metadata_changed_on_chmod() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("perm.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let file_resource = key(1);
    let outcome = watcher.watch(file_resource, &path, ClassSet::METADATA);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(&path, permissions).unwrap();

    drain_until(&mut watcher, |(resource, event)| {
        *resource == file_resource && changed_in(*event, ClassSet::METADATA)
    })
    .expect("expected a metadata change on file");

    drop(watcher);
}

#[test]
fn watch_path_with_nul_byte_returns_error() {
    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);

    let bad: &OsStr = OsStrExt::from_bytes(b"/tmp/has\0nul");
    let bad_path: Arc<Path> = Arc::from(Path::new(bad));

    // Path with embedded NUL → `CString::new` rejects → `Error::other` which carries no
    // `raw_os_error`, so the trait wrapper hits the `_ → Invariant { errno: 0 }` arm.
    let outcome = watcher.watch(resource, &bad_path, ClassSet::EMPTY);
    assert_eq!(
        outcome,
        WatchOutcome::Failed(WatchFailure::Invariant { errno: 0 }),
        "expected Invariant on NUL byte; got {outcome:?}"
    );
}

#[test]
fn watch_of_a_name_that_holds_nothing_finds_it_vanished() {
    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);

    let missing: Arc<Path> = Arc::from(Path::new("/this/path/does/not/exist/specter"));
    let outcome = watcher.watch(resource, &missing, ClassSet::EMPTY);
    assert_eq!(outcome, WatchOutcome::Vanished);
}

#[test]
fn unwatch_after_event_does_not_panic_on_subsequent_poll() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let file_resource = key(1);
    // CONTENT so the kernel actually queues an event for the write below — exercising the
    // late-event-drain path the test's contract covers.
    let outcome = watcher.watch(file_resource, &path, ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    std::fs::write(&path, "changed").unwrap();
    watcher.unwatch(file_resource);

    // Late event drain — the kernel may still deliver an event of the released wd, which routes to
    // no slot and is dropped. Test contract is "no panic / no error".
    let _ = drain_for(&mut watcher, Duration::from_millis(200));
    drop(watcher);
}
