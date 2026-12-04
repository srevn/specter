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
use slotmap::SlotMap;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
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
    let tmp = TempDir::new().unwrap();
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_dir = sm.insert(());

    let dir: Arc<Path> = Arc::from(tmp.path());
    let outcome = w.watch(r_dir, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir ok: {outcome:?}");

    std::fs::write(tmp.path().join("foo.c"), "x").unwrap();

    drain_until(&mut w, |(r, e)| *r == r_dir && changed_in(*e, ClassSet::STRUCTURE))
        .expect("expected a structure change on dir");

    drop(w);
}

#[test]
fn watch_file_observes_content_changed_on_write() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "initial").unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_file = sm.insert(());
    let outcome = w.watch(r_file, &path, ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch file ok: {outcome:?}");

    std::fs::write(&path, "updated more bytes here").unwrap();

    drain_until(&mut w, |(r, e)| *r == r_file && changed_in(*e, ClassSet::CONTENT))
        .expect("expected a content change on file");

    drop(w);
}

#[test]
fn watch_file_observes_removed_on_unlink() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("doomed.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_file = sm.insert(());
    // EMPTY events suffice: NOTE_DELETE is in the identity floor.
    let outcome = w.watch(r_file, &path, ClassSet::EMPTY);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch file ok: {outcome:?}");

    std::fs::remove_file(&path).unwrap();

    drain_until(&mut w, |(r, e)| *r == r_file && *e == FsEvent::Gone(Departure::Removed))
        .expect("expected Removed on file");

    drop(w);
}

#[test]
fn watch_file_observes_renamed_on_rename() {
    let tmp = TempDir::new().unwrap();
    let src: Arc<Path> = Arc::from(tmp.path().join("src.txt"));
    let dst = tmp.path().join("dst.txt");
    std::fs::write(&src, "x").unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_file = sm.insert(());
    // EMPTY events suffice: NOTE_RENAME is in the identity floor.
    let outcome = w.watch(r_file, &src, ClassSet::EMPTY);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    std::fs::rename(&src, &dst).unwrap();

    drain_until(&mut w, |(r, e)| *r == r_file && *e == FsEvent::Gone(Departure::Renamed))
        .expect("expected Renamed on file");

    drop(w);
}

#[test]
fn watch_file_observes_metadata_changed_on_chmod() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("perm.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_file = sm.insert(());
    let outcome = w.watch(r_file, &path, ClassSet::METADATA);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&path, perms).unwrap();

    drain_until(&mut w, |(r, e)| *r == r_file && changed_in(*e, ClassSet::METADATA))
        .expect("expected a metadata change on file");

    drop(w);
}

#[test]
fn watch_path_with_nul_byte_returns_error() {
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = sm.insert(());

    let bad: &OsStr = OsStrExt::from_bytes(b"/tmp/has\0nul");
    let bad_path: Arc<Path> = Arc::from(Path::new(bad));

    // The open fails before fstat.
    let res = w.watch(r, &bad_path, ClassSet::EMPTY);
    assert!(matches!(res, WatchOutcome::Failed(_)), "{res:?}");
}

#[test]
fn watch_of_a_name_that_holds_nothing_finds_it_vanished() {
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let r = SlotMap::<ResourceId, ()>::with_key().insert(());
    let missing: Arc<Path> = Arc::from(Path::new("/this/path/does/not/exist/specter"));
    assert_eq!(w.watch(r, &missing, ClassSet::EMPTY), WatchOutcome::Vanished);
}

/// A symlink, a socket and a FIFO are refused before anything is opened: the watch looks at the name
/// first. An open would have refused the first two with what it met (`ELOOP`, `EOPNOTSUPP`), and
/// the FIFO is left with no reader.
#[test]
fn a_symlink_a_socket_and_a_fifo_are_refused_unopened() {
    let tmp = TempDir::new().unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(tmp.path(), &link).unwrap();
    let socket = tmp.path().join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    let fifo = tmp.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    for path in [&link, &socket, &fifo] {
        let answer = w.watch(sm.insert(()), &Arc::from(path.as_path()), ClassSet::CONTENT);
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
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let r_file = SlotMap::<ResourceId, ()>::with_key().insert(());
    let outcome = w.watch(r_file, &path, ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    std::fs::write(&path, "changed").unwrap();
    w.unwatch(r_file);

    let late = drain_for(&mut w, Duration::from_millis(200));
    assert!(late.is_empty(), "a closed descriptor's queued note was drained: {late:?}");
}
