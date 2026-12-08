//! Real-fs round-trip. Each test sets up a watcher, runs one filesystem operation, and asserts that
//! the corresponding `FsEvent` arrives via `drain_ready`.
//!
//! Each test passes the minimum [`ClassSet`] needed to fire the event it asserts on (identity floor +
//! class-aware mapping):
//! - Terminal events (`Removed`, `Renamed`, `Revoked`) work with `EMPTY` because `IDENTITY_FLOOR =
//!   NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE` is OR-ed onto every registration.
//! - A `structure` change on a Dir needs [`ClassSet::STRUCTURE`].
//! - A `content` change on a File needs [`ClassSet::CONTENT`].
//! - A `metadata` change needs [`ClassSet::METADATA`].

use crate::{changed_in, drain_for, drain_until};
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher, WatchFailure};
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn watch_dir_observes_structure_changed_on_create() {
    let temp_dir = TempDir::new().unwrap();
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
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

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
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

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let file_resource = key(1);
    // EMPTY events suffice: NOTE_DELETE is in the identity floor.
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

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let file_resource = key(1);
    // EMPTY events suffice: NOTE_RENAME is in the identity floor.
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

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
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
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);

    let bad: &OsStr = OsStrExt::from_bytes(b"/tmp/has\0nul");
    let bad_path: Arc<Path> = Arc::from(Path::new(bad));

    // The open fails before fstat.
    let outcome = watcher.watch(resource, &bad_path, ClassSet::EMPTY);
    assert!(matches!(outcome, WatchOutcome::Failed(_)), "{outcome:?}");
}

#[test]
fn watch_of_a_name_that_holds_nothing_finds_it_vanished() {
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);
    let missing: Arc<Path> = Arc::from(Path::new("/this/path/does/not/exist/specter"));
    assert_eq!(watcher.watch(resource, &missing, ClassSet::EMPTY), WatchOutcome::Vanished);
}

/// A symlink, a socket and a FIFO are refused before anything is opened: the watch looks at the name
/// first. An open would have refused the first two with what it met (`ELOOP`, `EOPNOTSUPP`), and
/// the FIFO is left with no reader.
#[test]
fn a_symlink_a_socket_and_a_fifo_are_refused_unopened() {
    let temp_dir = TempDir::new().unwrap();
    let link = temp_dir.path().join("link");
    std::os::unix::fs::symlink(temp_dir.path(), &link).unwrap();
    let socket = temp_dir.path().join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    let fifo = temp_dir.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    for (number, path) in (1..).zip([&link, &socket, &fifo]) {
        let answer = watcher.watch(key(number), &Arc::from(path.as_path()), ClassSet::CONTENT);
        let refused = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::ENOTSUP });
        assert_eq!(answer, refused, "{path:?}");
    }
    let writer = OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK).open(&fifo);
    assert_eq!(writer.map_err(|e| e.raw_os_error()).err(), Some(Some(libc::ENXIO)), "a reader");
}

/// A note queued on a descriptor goes with it: a write's note, queued before its slot's unwatch, is
/// never drained. The drain's lookup of a note's slot rests on it.
#[test]
fn a_note_queued_before_an_unwatch_is_never_drained() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let file_resource = key(1);
    let outcome = watcher.watch(file_resource, &path, ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    std::fs::write(&path, "changed").unwrap();
    watcher.unwatch(file_resource);

    let late = drain_for(&mut watcher, Duration::from_millis(200));
    assert!(late.is_empty(), "a closed descriptor's queued note was drained: {late:?}");
}
