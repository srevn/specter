//! What the watcher makes of what each operation on a watched regular file raises, under each of
//! the three registrations that hear a file: the kernel's own records, judged against the file's
//! own stats. Mirror of `kqueue_notes.rs`, its column the kernel's: a truncation and a modification
//! time set alone are writes here, and a `touch` raises the attribute record alone. Linux only.

#![cfg(target_os = "linux")]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::testkit::kernel;
use specter_sensor::{FsWatcher, InotifyWatcher, WatcherEvent};
use std::fs::{self, FileTimes, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// An operation on a watched file `f`, four kilobytes long; `f`'s second name, `f2`, is made before
/// the watch where the operation removes it.
#[derive(Clone, Copy, Debug)]
enum Op {
    Nothing,
    OpenAndClose,
    Append,
    Rewrite,
    Truncate,
    OpenTruncating,
    SetModified,
    SetAccessed,
    Touch,
    Chmod,
    SetXattr,
    Link,
    UnlinkSecond,
    Rename,
    MapRead,
    MapWrite,
    Run,
}

impl Op {
    fn apply(self, f: &Path, f2: &Path) -> io::Result<()> {
        let open = || OpenOptions::new().write(true).open(f);
        let set_times = |times| fs::File::open(f)?.set_times(times);
        let then = SystemTime::UNIX_EPOCH;
        match self {
            Self::Nothing => Ok(()),
            Self::OpenAndClose => OpenOptions::new().read(true).write(true).open(f).map(drop),
            Self::Append => OpenOptions::new().append(true).open(f)?.write_all(&[b'b'; 16]),
            Self::Rewrite => open()?.write_all_at(&[b'c'; 4096], 0),
            Self::Truncate => open()?.set_len(2048),
            Self::OpenTruncating => OpenOptions::new().write(true).truncate(true).open(f).map(drop),
            Self::SetModified => set_times(FileTimes::new().set_modified(then)),
            Self::SetAccessed => set_times(FileTimes::new().set_accessed(then)),
            Self::Touch => set_times(FileTimes::new().set_accessed(then).set_modified(then)),
            Self::Chmod => fs::set_permissions(f, Permissions::from_mode(0o640)),
            Self::SetXattr => kernel::set_xattr(f),
            Self::Link => fs::hard_link(f, f2),
            Self::UnlinkSecond => fs::remove_file(f2),
            Self::Rename => fs::rename(f, f.with_extension("renamed")),
            Self::MapRead => kernel::map(f),
            Self::MapWrite => kernel::write_mapped(f),
            Self::Run => Command::new(f).status().map(drop),
        }
    }
}

/// Each operation, and what the watcher makes of it under `content`, under `metadata`, and under
/// both.
fn corpus() -> [(Op, [Option<FsEvent>; 3]); 17] {
    let content = Some(FsEvent::Changed(ClassSet::CONTENT));
    let metadata = Some(FsEvent::Changed(ClassSet::METADATA));
    let both = Some(FsEvent::Changed(ClassSet::CONTENT | ClassSet::METADATA));
    let renamed = Some(FsEvent::Gone(Departure::Renamed));
    [
        (Op::Nothing, [None, None, None]),
        (Op::OpenAndClose, [content, None, content]),
        (Op::Append, [content, None, content]),
        (Op::Rewrite, [content, None, content]),
        (Op::Truncate, [content, None, content]),
        (Op::OpenTruncating, [content, None, content]),
        (Op::SetModified, [content, None, content]),
        (Op::SetAccessed, [None, None, None]),
        (Op::Touch, [content, metadata, both]),
        (Op::Chmod, [None, metadata, metadata]),
        (Op::SetXattr, [None, metadata, metadata]),
        (Op::Link, [None, metadata, metadata]),
        (Op::UnlinkSecond, [None, metadata, metadata]),
        (Op::Rename, [renamed, renamed, renamed]),
        (Op::MapRead, [None, None, None]),
        (Op::MapWrite, [content, None, content]),
        (Op::Run, [None, None, None]),
    ]
}

/// Every `Fs` event the watcher emits over the next `dur`.
fn drain_for(w: &mut InotifyWatcher, dur: Duration) -> Vec<(ResourceId, FsEvent)> {
    let deadline = Instant::now() + dur;
    let mut poll = Poll::new().expect("mio Poll");
    let raw = w.as_fd().as_raw_fd();
    poll.registry()
        .register(&mut SourceFd(&raw), Token(0), Interest::READABLE)
        .expect("register inotify fd");
    let mut events = Events::with_capacity(8);
    let mut out = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        if poll.poll(&mut events, Some(left.min(Duration::from_millis(50)))).is_err() {
            break;
        }
        let mut drained = Vec::new();
        w.drain_ready(&mut drained).expect("the watcher drains");
        out.extend(drained.into_iter().map(|ev| match ev {
            WatcherEvent::Fs { resource, event } => (resource, event),
            WatcherEvent::Overflow { scope } => panic!("seventeen files overflowed: {scope:?}"),
        }));
    }
    out
}

/// Each operation on a file of its own, watched under `events`; what its slot drew, against the
/// corpus's `column`.
fn run_the_corpus(events: ClassSet, column: usize) {
    let tmp = tempfile::tempdir().unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut slots = SlotMap::<ResourceId, ()>::with_key();
    let cases: Vec<(Op, PathBuf, PathBuf, ResourceId, Option<FsEvent>)> = corpus()
        .into_iter()
        .enumerate()
        .map(|(i, (op, expected))| {
            let f = tmp.path().join(format!("o{i:02}"));
            let f2 = tmp.path().join(format!("o{i:02}-second"));
            match op {
                Op::Run => {
                    fs::write(&f, "#!/bin/sh\nexit 0\n").unwrap();
                    fs::set_permissions(&f, Permissions::from_mode(0o755)).unwrap();
                }
                _ => fs::write(&f, [b'a'; 4096]).unwrap(),
            }
            if matches!(op, Op::UnlinkSecond) {
                fs::hard_link(&f, &f2).unwrap();
            }
            let r = slots.insert(());
            let placed = w.watch(r, &Arc::from(f.as_path()), events);
            assert!(matches!(placed, WatchOutcome::Placed(_)), "{op:?}: {placed:?}");
            (op, f, f2, r, expected[column])
        })
        .collect();
    let quiet = drain_for(&mut w, Duration::from_millis(100));
    assert!(quiet.is_empty(), "the watches alone raised {quiet:?}");

    for (op, f, f2, ..) in &cases {
        op.apply(f, f2).unwrap_or_else(|e| panic!("{op:?}: {e}"));
    }
    let drawn = drain_for(&mut w, Duration::from_millis(300));
    let wrong: Vec<_> = cases
        .iter()
        .filter_map(|&(op, _, _, r, expected)| {
            let got: Vec<FsEvent> =
                drawn.iter().filter(|(slot, _)| *slot == r).map(|&(_, event)| event).collect();
            (got != Vec::from_iter(expected)).then_some((op, expected, got))
        })
        .collect();
    assert!(wrong.is_empty(), "under {events:?}, (operation, expected, drawn): {wrong:#?}");
}

#[test]
fn the_corpus_under_content() {
    run_the_corpus(ClassSet::CONTENT, 0);
}

#[test]
fn the_corpus_under_metadata() {
    run_the_corpus(ClassSet::METADATA, 1);
}

#[test]
fn the_corpus_under_content_and_metadata() {
    run_the_corpus(ClassSet::CONTENT | ClassSet::METADATA, 2);
}
