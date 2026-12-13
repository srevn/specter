//! What the watcher makes of what each operation on a watched regular file raises, under each of
//! the three registrations that hear a file: the kernel's own notes, judged against the kernel's
//! own stats, on the volume the test runs on.

use crate::drain_for;
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::testkit::kernel;
use specter_sensor::{KqueueWatcher, Watcher};
use std::fs::{self, FileTimes, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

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
        match self {
            Self::Nothing => Ok(()),
            Self::OpenAndClose => OpenOptions::new().read(true).write(true).open(f).map(drop),
            Self::Append => OpenOptions::new().append(true).open(f)?.write_all(&[b'b'; 16]),
            Self::Rewrite => open()?.write_all_at(&[b'c'; 4096], 0),
            Self::Truncate => open()?.set_len(2048),
            Self::OpenTruncating => OpenOptions::new().write(true).truncate(true).open(f).map(drop),
            Self::SetModified => {
                fs::File::open(f)?.set_times(FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))
            }
            Self::SetAccessed => {
                fs::File::open(f)?.set_times(FileTimes::new().set_accessed(SystemTime::UNIX_EPOCH))
            }
            Self::Chmod => fs::set_permissions(f, Permissions::from_mode(0o640)),
            Self::SetXattr => kernel::set_xattr(f),
            Self::Link => fs::hard_link(f, f2),
            Self::UnlinkSecond => fs::remove_file(f2),
            Self::Rename => fs::rename(f, f.with_extension("renamed")),
            Self::MapRead => kernel::map_read(f),
            Self::MapWrite => kernel::map_write(f),
            Self::Run => Command::new(f).status().map(drop),
        }
    }
}

/// Each operation, and what the watcher makes of it under `content`, under `metadata`, and under
/// both, on a volume whose file system is `file_system`.
fn corpus(file_system: &str) -> [(Op, [Option<FsEvent>; 3]); 16] {
    let content = Some(FsEvent::Changed(ClassSet::CONTENT));
    let metadata = Some(FsEvent::Changed(ClassSet::METADATA));
    let both = Some(FsEvent::Changed(ClassSet::CONTENT | ClassSet::METADATA));
    let renamed = Some(FsEvent::Gone(Departure::Renamed));
    // An access time set alone and an extended attribute set each raise the attribute note, which
    // stands where the stat shows the status change time moved: ZFS and UFS move it for both, APFS
    // for the attribute alone, and tmpfs for neither.
    let accessed = match file_system {
        "zfs" | "ufs" => [None, metadata, metadata],
        _ => [None, None, None],
    };
    let xattr = match file_system {
        "tmpfs" => [None, None, None],
        _ => [None, metadata, metadata],
    };
    // A store through a shared mapping raises the write note where the volume writes its pages back
    // through the file system's write: APFS's, beside the attribute note the mapping raised, and
    // UFS's. ZFS and tmpfs move the file's stamps and raise nothing.
    let mapped = match file_system {
        "zfs" | "tmpfs" => [None, None, None],
        "ufs" => [content, None, content],
        _ => [content, metadata, both],
    };
    [
        (Op::Nothing, [None, None, None]),
        (Op::OpenAndClose, [None, None, None]),
        (Op::Append, [content, None, content]),
        (Op::Rewrite, [content, None, content]),
        (Op::Truncate, [content, metadata, both]),
        (Op::OpenTruncating, [content, metadata, both]),
        (Op::SetModified, [content, metadata, both]),
        (Op::SetAccessed, accessed),
        (Op::Chmod, [None, metadata, metadata]),
        (Op::SetXattr, xattr),
        (Op::Link, [None, metadata, metadata]),
        (Op::UnlinkSecond, [None, metadata, metadata]),
        (Op::Rename, [renamed, renamed, renamed]),
        (Op::MapRead, [None, None, None]),
        (Op::MapWrite, mapped),
        (Op::Run, [None, None, None]),
    ]
}

/// Each operation on a file of its own, watched under `events`; what its slot drew, against the
/// corpus's `column`.
fn run_the_corpus(events: ClassSet, column: usize) {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_system = kernel::file_system(temp_dir.path()).unwrap();
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let cases: Vec<(Op, PathBuf, PathBuf, ResourceId, Option<FsEvent>)> = (0..)
        .zip(corpus(&file_system))
        .map(|(index, (op, expected))| {
            let f = temp_dir.path().join(format!("o{index:02}"));
            let f2 = temp_dir.path().join(format!("o{index:02}-second"));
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
            let resource = key(index + 1);
            let placed = watcher.watch(resource, &Arc::from(f.as_path()), events);
            assert!(matches!(placed, WatchOutcome::Placed(_)), "{op:?}: {placed:?}");
            (op, f, f2, resource, expected[column])
        })
        .collect();
    let quiet = drain_for(&mut watcher, Duration::from_millis(100));
    assert!(quiet.is_empty(), "the watches alone raised {quiet:?}");

    for (op, f, f2, ..) in &cases {
        op.apply(f, f2).unwrap_or_else(|e| panic!("{op:?}: {e}"));
    }
    let drawn = drain_for(&mut watcher, Duration::from_millis(300));
    let wrong: Vec<_> = cases
        .iter()
        .filter_map(|&(op, _, _, resource, expected)| {
            let got: Vec<FsEvent> =
                drawn.iter().filter(|(r, _)| *r == resource).map(|&(_, event)| event).collect();
            (got != Vec::from_iter(expected)).then_some((op, expected, got))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "on {file_system}, under {events:?}, (operation, expected, drawn): {wrong:#?}"
    );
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
