//! Non-blocking-drain semantics on the kqueue watcher.
//!
//! The trait contract: [`FsWatcher::drain_ready`] is non-blocking, and its caller waits on the
//! watcher's descriptor ([`crate::wait`]).

use crate::{PATIENCE, queued};
use specter_core::testkit::key;
use specter_core::{ClassSet, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher, Watcher, WatcherEvent};
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// `drain_ready` on a watcher with no pending kernel records returns `Ok(0)` promptly without
/// blocking.
#[test]
fn drain_ready_returns_promptly_on_empty_queue() {
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let mut buf: Vec<WatcherEvent> = Vec::new();
    let start = Instant::now();
    let read = watcher.drain_ready(&mut buf).expect("drain ok");
    let elapsed = start.elapsed();
    assert_eq!(read, 0, "an empty queue holds no record");
    assert_eq!(buf, [] as [WatcherEvent; 0]);
    assert!(elapsed < Duration::from_millis(50), "drain_ready must not block; took {elapsed:?}");
    drop(watcher);
}

/// A drain answers the records it read, though none made an event: a chmod raises a record on a file
/// watched for its content, which the watcher judges to say nothing of its bytes.
#[test]
fn a_drain_answers_the_records_it_read_though_none_made_an_event() {
    let temp_dir = TempDir::new().unwrap();
    let f = temp_dir.path().join("f");
    fs::write(&f, "x").unwrap();
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);
    let outcome = watcher.watch(resource, &Arc::from(f.as_path()), ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch f ok: {outcome:?}");

    fs::set_permissions(&f, Permissions::from_mode(0o600)).unwrap();
    assert!(queued(&watcher, PATIENCE), "a record is queued");
    let mut buf: Vec<WatcherEvent> = Vec::new();
    assert_eq!(watcher.drain_ready(&mut buf).expect("drain"), 1, "the chmod's record is read");
    assert!(buf.is_empty(), "and makes no event: {buf:?}");
}

/// A drain reads what the queue holds when it is taken: under writers that never pause, a note a
/// file, though each file's note is queued again while the drain reads.
#[test]
fn a_drain_reads_what_is_queued_when_it_is_taken() {
    const FILES: usize = 4;
    let temp_dir = TempDir::new().unwrap();
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let files: Vec<PathBuf> = (0..FILES).map(|i| temp_dir.path().join(format!("f{i}"))).collect();
    for (number, path) in (1..).zip(&files) {
        fs::write(path, "").unwrap();
        let outcome = watcher.watch(key(number), &Arc::from(path.as_path()), ClassSet::CONTENT);
        assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch {path:?} ok: {outcome:?}");
    }
    // Each writer's first write queues its file's note before the barrier lets the drain go.
    let (written, stop) = (&Barrier::new(FILES + 1), &AtomicBool::new(false));
    let read = thread::scope(|scope| {
        for path in &files {
            scope.spawn(move || {
                let mut file = OpenOptions::new().append(true).open(path).unwrap();
                file.write_all(b"x").unwrap();
                written.wait();
                while !stop.load(Ordering::Relaxed) {
                    file.write_all(b"x").unwrap();
                }
            });
        }
        written.wait();
        thread::sleep(Duration::from_millis(20));
        let read = watcher.drain_ready(&mut Vec::new()).expect("drain");
        stop.store(true, Ordering::Relaxed);
        read
    });
    assert_eq!(read, FILES, "a note a file");
}
