//! Real-fs round-trip. Each test sets up a watcher, runs one filesystem operation, and asserts that
//! the corresponding `FsEvent` arrives via `drain_ready` driven by a `mio::Poll` registered on the
//! watcher's `AsFd::as_fd`. macOS / FreeBSD only — kqueue is BSD-only.
//!
//! Each test passes the minimum [`ClassSet`] needed to fire the event it asserts on (identity floor +
//! class-aware mapping):
//! - Terminal events (`Removed`, `Renamed`, `Revoked`) work with `EMPTY` because `IDENTITY_FLOOR =
//!   NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE` is OR-ed onto every registration.
//! - A `structure` change on a Dir needs [`ClassSet::STRUCTURE`].
//! - A `content` change on a File needs [`ClassSet::CONTENT`].
//! - A `metadata` change needs [`ClassSet::METADATA`].

// `iter_with_drain`: `buf.drain(..)` is the canonical way to consume a `Vec` while preserving its
// allocation. Required here because the helper reuses the same buffer across the drain-loop's
// iterations.
#![allow(clippy::iter_with_drain)]
#![cfg(any(target_os = "macos", target_os = "freebsd"))]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher, WatchFailure, WatcherEvent};
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Build a `mio::Poll` registered on the watcher's kqueue fd. The helper centralises the "register
/// `as_fd()` for READABLE" boilerplate the drain loops below share — `drain_ready` is non-blocking
/// by trait, so the caller blocks via the reactor.
fn poll_for(w: &KqueueWatcher) -> Poll {
    let poll = Poll::new().expect("mio Poll");
    let raw = w.as_fd().as_raw_fd();
    poll.registry()
        .register(&mut SourceFd(&raw), Token(0), Interest::READABLE)
        .expect("register kqueue fd");
    poll
}

/// Drain events from `w` into a `(ResourceId, FsEvent)` accumulator until at least one matches `pred`
/// or the deadline elapses. Returns the accumulated events.
///
/// Blocks via `mio::Poll` on the watcher's `AsFd::as_fd`; pumps every readable edge through
/// `drain_ready`. Spurious wakes are harmless — `drain_ready` is idempotent on an empty queue
/// (`Ok(0)`).
///
/// kqueue must not emit [`WatcherEvent::Overflow`] under v1 (`EV_CLEAR` coalesces but never silently
/// drops at the kernel level); the helper `panic!`s if it sees one so a future regression here
/// surfaces as a loud test failure rather than silent event loss.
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
        for ev in buf.drain(..) {
            match ev {
                WatcherEvent::Fs { resource, event } => out.push((resource, event)),
                WatcherEvent::Overflow { scope } => {
                    panic!("kqueue must not emit WatcherEvent::Overflow; got scope={scope:?}");
                }
            }
        }
        if out.iter().any(&pred) {
            return out;
        }
    }
    out
}

/// Drain whatever the watcher emits for `dur`. Returns the raw [`WatcherEvent`] sequence (no
/// `Overflow` panic — late-event tests inspect both variants in `out`).
fn drain_for(w: &mut KqueueWatcher, dur: Duration) -> Vec<WatcherEvent> {
    let deadline = Instant::now() + dur;
    let mut poll = poll_for(w);
    let mut events = Events::with_capacity(8);
    let mut out: Vec<WatcherEvent> = Vec::new();
    while Instant::now() < deadline {
        let timeout = (deadline - Instant::now()).min(Duration::from_millis(50));
        if poll.poll(&mut events, Some(timeout)).is_err() {
            break;
        }
        if w.drain_ready(&mut out).is_err() {
            break;
        }
    }
    out
}

fn fresh_id(sm: &mut SlotMap<ResourceId, ()>) -> ResourceId {
    sm.insert(())
}

/// Whether `e` is a change in `class`. A real watcher's set holds whatever else the slot's classes
/// caught with it, so a test asks for the class it provoked, not the whole set.
const fn changed_in(e: FsEvent, class: ClassSet) -> bool {
    matches!(e, FsEvent::Changed(classes) if classes.contains(class))
}

#[test]
fn watch_dir_observes_structure_changed_on_create() {
    let tmp = TempDir::new().unwrap();
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_dir = fresh_id(&mut sm);

    let dir: Arc<Path> = Arc::from(tmp.path());
    let outcome = w.watch(r_dir, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir ok: {outcome:?}");

    std::fs::write(tmp.path().join("foo.c"), "x").unwrap();

    let out = drain_until(
        &mut w,
        |(r, e)| *r == r_dir && changed_in(*e, ClassSet::STRUCTURE),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(r, e)| *r == r_dir && changed_in(*e, ClassSet::STRUCTURE)),
        "expected a structure change on dir, got {out:?}"
    );

    drop(w);
}

#[test]
fn watch_file_observes_content_changed_on_write() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("file.txt"));
    std::fs::write(&path, "initial").unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_file = fresh_id(&mut sm);
    let outcome = w.watch(r_file, &path, ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch file ok: {outcome:?}");

    std::fs::write(&path, "updated more bytes here").unwrap();

    let out = drain_until(
        &mut w,
        |(r, e)| *r == r_file && changed_in(*e, ClassSet::CONTENT),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(r, e)| *r == r_file && changed_in(*e, ClassSet::CONTENT)),
        "expected a content change on file, got {out:?}"
    );

    drop(w);
}

#[test]
fn watch_file_observes_removed_on_unlink() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("doomed.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_file = fresh_id(&mut sm);
    // EMPTY events suffice: NOTE_DELETE is in the identity floor.
    let outcome = w.watch(r_file, &path, ClassSet::EMPTY);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch file ok: {outcome:?}");

    std::fs::remove_file(&path).unwrap();

    let out = drain_until(
        &mut w,
        |(r, e)| *r == r_file && *e == FsEvent::Gone(Departure::Removed),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(r, e)| *r == r_file && *e == FsEvent::Gone(Departure::Removed)),
        "expected Removed on file, got {out:?}"
    );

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
    let r_file = fresh_id(&mut sm);
    // EMPTY events suffice: NOTE_RENAME is in the identity floor.
    let outcome = w.watch(r_file, &src, ClassSet::EMPTY);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    std::fs::rename(&src, &dst).unwrap();

    let out = drain_until(
        &mut w,
        |(r, e)| *r == r_file && *e == FsEvent::Gone(Departure::Renamed),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(r, e)| *r == r_file && *e == FsEvent::Gone(Departure::Renamed)),
        "expected Renamed on file, got {out:?}"
    );

    drop(w);
}

#[test]
fn watch_file_observes_metadata_changed_on_chmod() {
    let tmp = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(tmp.path().join("perm.txt"));
    std::fs::write(&path, "x").unwrap();

    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r_file = fresh_id(&mut sm);
    let outcome = w.watch(r_file, &path, ClassSet::METADATA);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&path, perms).unwrap();

    let out = drain_until(
        &mut w,
        |(r, e)| *r == r_file && changed_in(*e, ClassSet::METADATA),
        Duration::from_secs(2),
    );
    assert!(
        out.iter().any(|(r, e)| *r == r_file && changed_in(*e, ClassSet::METADATA)),
        "expected a metadata change on file, got {out:?}"
    );

    drop(w);
}

#[test]
fn watch_path_with_nul_byte_returns_error() {
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let r = fresh_id(&mut sm);

    let bad: &OsStr = OsStrExt::from_bytes(b"/tmp/has\0nul");
    let bad_path: Arc<Path> = Arc::from(Path::new(bad));

    // The open fails before fstat.
    let res = w.watch(r, &bad_path, ClassSet::EMPTY);
    assert!(matches!(res, WatchOutcome::Failed(_)), "{res:?}");
}

#[test]
fn watch_of_a_name_that_holds_nothing_finds_it_vanished() {
    let mut w = KqueueWatcher::new(usize::MAX).unwrap();
    let r = fresh_id(&mut SlotMap::with_key());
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
        let answer = w.watch(fresh_id(&mut sm), &Arc::from(path.as_path()), ClassSet::CONTENT);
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
    let r_file = fresh_id(&mut SlotMap::with_key());
    let outcome = w.watch(r_file, &path, ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "{outcome:?}");

    std::fs::write(&path, "changed").unwrap();
    w.unwatch(r_file);

    let late = drain_for(&mut w, Duration::from_millis(200));
    assert!(late.is_empty(), "a closed descriptor's queued note was drained: {late:?}");
}
