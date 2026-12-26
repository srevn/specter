//! Non-blocking-drain semantics on the inotify watcher.
//!
//! The trait contract: [`FsWatcher::drain_ready`] is non-blocking, [`AsFd::as_fd`] is the readiness
//! substrate, and the caller blocks via a reactor (`mio::Poll`) on the fd. Linux twin of
//! `kqueue::wake` — pins the same contract against the kernel-backed inotify fd.

use crate::{PATIENCE, queued};
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use specter_core::testkit::key;
use specter_core::{ClassSet, EntryKind, FsEvent, LookOutcome, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, Watcher, WatcherEvent};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// `drain_ready` on a watcher with no pending kernel records returns `Ok(0)` promptly without
/// blocking. The trait's non-blocking contract: the caller blocks via a reactor on `AsFd::as_fd`,
/// not inside the watcher.
#[test]
fn drain_ready_returns_promptly_on_empty_queue() {
    let mut watcher = InotifyWatcher::new().unwrap();
    let mut buf: Vec<WatcherEvent> = Vec::new();
    let start = Instant::now();
    let read = watcher.drain_ready(&mut buf).expect("drain ok");
    let elapsed = start.elapsed();
    assert_eq!(read, 0, "an empty queue holds no record");
    assert_eq!(buf, [] as [WatcherEvent; 0]);
    assert!(elapsed < Duration::from_millis(50), "drain_ready must not block; took {elapsed:?}");
    drop(watcher);
}

/// A `mio::Poll` registered on the watcher's `AsFd::as_fd()` observes the canonical "register → poll
/// → drain → idle" sequence the production driver exercises against a real inotify fd. Linux twin
/// of `kqueue::wake::poll_then_drain_returns_kernel_events`.
#[test]
fn poll_then_drain_returns_kernel_events() {
    let temp_dir = TempDir::new().unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);
    let dir: Arc<Path> = Arc::from(temp_dir.path());
    let outcome = watcher.watch(resource, &dir, ClassSet::STRUCTURE);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch dir ok: {outcome:?}");

    let mut poll = Poll::new().unwrap();
    let raw = watcher.as_fd().as_raw_fd();
    poll.registry().register(&mut SourceFd(&raw), Token(0), Interest::READABLE).expect("register");

    // Trigger a kernel event.
    std::fs::write(temp_dir.path().join("a"), "x").unwrap();

    // Block on the reactor; drain on every readable edge until the expected event lands or the
    // deadline elapses.
    let mut events = Events::with_capacity(4);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_event = false;
    let mut buf: Vec<WatcherEvent> = Vec::new();
    while Instant::now() < deadline && !saw_event {
        let timeout = (deadline - Instant::now()).min(Duration::from_millis(100));
        poll.poll(&mut events, Some(timeout)).expect("poll");
        buf.clear();
        watcher.drain_ready(&mut buf).expect("drain");
        for event in &buf {
            if let WatcherEvent::Fs { resource: r, event: FsEvent::Changed(classes) } = event
                && *r == resource
                && classes.contains(ClassSet::STRUCTURE)
            {
                saw_event = true;
            }
        }
    }
    assert!(saw_event, "registered reactor must observe a structure change");
    drop(watcher);
}

/// A drain answers the records it read, though none made an event: a chmod raises a record on a file
/// watched for its content, which the watcher judges to say nothing of its bytes.
#[test]
fn a_drain_answers_the_records_it_read_though_none_made_an_event() {
    let temp_dir = TempDir::new().unwrap();
    let f = temp_dir.path().join("f");
    fs::write(&f, "x").unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);
    let outcome = watcher.watch(resource, &Arc::from(f.as_path()), ClassSet::CONTENT);
    assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch f ok: {outcome:?}");

    fs::set_permissions(&f, Permissions::from_mode(0o600)).unwrap();
    assert!(queued(&watcher, Duration::from_secs(2)), "a record is queued within two seconds");
    let mut buf: Vec<WatcherEvent> = Vec::new();
    assert_eq!(watcher.drain_ready(&mut buf).expect("drain"), 1, "the chmod's record is read");
    assert!(buf.is_empty(), "and makes no event: {buf:?}");
}

/// A drain comes back under writers that never pause, each on a file of its own: the kernel merges
/// no records of two files, so they fill the queue faster than any read empties it.
#[test]
fn a_drain_comes_back_under_writers_that_never_pause() {
    const WRITERS: usize = 4;
    let temp_dir = TempDir::new().unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let files: Vec<PathBuf> = (0..WRITERS).map(|i| temp_dir.path().join(format!("f{i}"))).collect();
    for (number, path) in (1..).zip(&files) {
        fs::write(path, "x").unwrap();
        let outcome = watcher.watch(key(number), &Arc::from(path.as_path()), ClassSet::CONTENT);
        assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch {path:?} ok: {outcome:?}");
    }
    let (written, stop) = (&Barrier::new(WRITERS + 1), &AtomicBool::new(false));
    let (drained, is_drained) = mpsc::channel();
    let answered = thread::scope(|scope| {
        for path in &files {
            scope.spawn(move || {
                let file = OpenOptions::new().write(true).open(path).unwrap();
                file.write_all_at(b"y", 0).unwrap();
                written.wait();
                while !stop.load(Ordering::Relaxed) {
                    file.write_all_at(b"y", 0).unwrap();
                }
            });
        }
        written.wait();
        scope.spawn(move || drained.send(watcher.drain_ready(&mut Vec::new())));
        let answered = is_drained.recv_timeout(PATIENCE);
        stop.store(true, Ordering::Relaxed);
        answered
    });
    let read = answered.expect("the drain comes back while they write").expect("drain");
    assert!(read > 0, "it read what they wrote");
}

/// A drain reads on while it gains on a writer, and leaves next to nothing queued: the backlog it
/// begins with takes so long to read that the writer adds a hundred records meanwhile, many of which
/// one that read no further than it found would leave there.
#[test]
fn a_drain_reads_on_while_it_gains_on_a_writer() {
    const BACKLOG: usize = 8_000;
    let temp_dir = TempDir::new().unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let files: Vec<File> = (1..=4)
        .map(|slot| {
            let path = temp_dir.path().join(format!("f{slot}"));
            let file = File::create(&path).unwrap();
            let outcome = watcher.watch(key(slot), &Arc::from(path), ClassSet::CONTENT);
            assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch f{slot}: {outcome:?}");
            file
        })
        .collect();
    // Two files a hand, written in turn: the kernel merges no record into the one before it.
    let (written, stop) = (&AtomicUsize::new(0), &AtomicBool::new(false));
    let write = |file: &File| {
        file.write_all_at(b"y", 0).unwrap();
        written.fetch_add(1, Ordering::SeqCst);
    };
    let (came, left) = thread::scope(|scope| {
        scope.spawn(|| {
            for file in files[2..].iter().cycle().take_while(|_| !stop.load(Ordering::Relaxed)) {
                write(file);
                let paused = Instant::now();
                while paused.elapsed() < Duration::from_micros(20) {
                    std::hint::spin_loop();
                }
            }
        });
        let (mut read, mut came, mut left) = (0, 0, 0);
        for _ in 0..10 {
            files[..2].iter().cycle().take(BACKLOG).for_each(write);
            let begun = written.load(Ordering::SeqCst);
            read += watcher.drain_ready(&mut Vec::new()).unwrap();
            let ended = written.load(Ordering::SeqCst);
            came += ended - begun;
            left += ended.saturating_sub(read);
        }
        stop.store(true, Ordering::Relaxed);
        (came, left)
    });
    assert!(left * 10 <= came, "{left} records left of {came} that came while the drains read");
}

/// A call a run makes of the watcher: an ask, which reads the kernel's queue whatever its name holds,
/// a let-go or a look, which reads it where a pace has passed.
#[derive(Clone, Copy, Debug)]
enum Call {
    Ask,
    AskAtNothing,
    LetGo,
    Look,
}

/// A record queued inside a run of calls is read off the kernel's queue by the next ask, or by the
/// let-go or the look a pace after it, and waits for the next drain, which hands it over and counts
/// it though the queue holds no more of it: the watcher owes that drain, as no record is left to
/// wake a poll for it. A let-go queues its own `IN_IGNORED` after its read.
#[test]
fn a_record_read_inside_a_run_of_calls_waits_for_the_next_drain() {
    for call in [Call::Ask, Call::AskAtNothing, Call::LetGo, Call::Look] {
        let temp_dir = TempDir::new().unwrap();
        let (a, b) = (temp_dir.path().join("a"), temp_dir.path().join("b"));
        let mut watcher = InotifyWatcher::new().unwrap();
        let (resource_a, resource_b) = (key(1), key(2));
        for (resource, path) in [(resource_a, &a), (resource_b, &b)] {
            fs::write(path, "x").unwrap();
            let outcome = watcher.watch(resource, &Arc::from(path.as_path()), ClassSet::CONTENT);
            assert!(matches!(outcome, WatchOutcome::Placed(_)), "watch ok: {outcome:?}");
        }

        OpenOptions::new().append(true).open(&a).unwrap().write_all(b"y").unwrap();
        assert!(queued(&watcher, Duration::from_secs(2)), "a record is queued within two seconds");
        assert!(!watcher.owes(), "a record no read took is the kernel's");
        match call {
            Call::Ask => {
                let outcome = watcher.watch(resource_b, &Arc::from(b.as_path()), ClassSet::CONTENT);
                assert!(matches!(outcome, WatchOutcome::Kept(_)), "b kept: {outcome:?}");
            }
            Call::AskAtNothing => {
                let nothing = Arc::from(temp_dir.path().join("nothing"));
                let outcome = watcher.watch(key(3), &nothing, ClassSet::CONTENT);
                assert_eq!(outcome, WatchOutcome::Vanished);
            }
            Call::LetGo => {
                std::thread::sleep(InotifyWatcher::PACE);
                watcher.unwatch(resource_b);
            }
            Call::Look => {
                std::thread::sleep(InotifyWatcher::PACE);
                assert_eq!(watcher.look(&b), LookOutcome::Found(EntryKind::File), "b looked at");
            }
        }
        assert!(watcher.owes(), "the call read the record: {call:?}");
        if !matches!(call, Call::LetGo) {
            assert!(!queued(&watcher, Duration::ZERO), "and left none queued: {call:?}");
        }

        let mut buf: Vec<WatcherEvent> = Vec::new();
        assert!(
            watcher.drain_ready(&mut buf).expect("drain") > 0,
            "the drain counts what the call read"
        );
        assert!(
            matches!(
                buf.as_slice(),
                [WatcherEvent::Fs { resource, event: FsEvent::Changed(classes) }]
                    if *resource == resource_a && classes.contains(ClassSet::CONTENT)
            ),
            "a's write, handed over: {buf:?}"
        );
        assert!(!watcher.owes(), "handed over once");
    }
}
