//! A delete or a rename note is the watched file's departure only where its name no longer holds
//! it: the same notes are raised where another of its names is unlinked.

use crate::drain_for;
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// What is done to a watched file `f`, alone in its directory.
#[derive(Clone, Copy, Debug)]
enum Case {
    /// A second name made, and removed.
    SecondNameRemoved,
    /// A second name, made before the watch, renamed: a rename note, and nothing else.
    SecondNameRenamed,
    /// A second name made, and the watched one removed.
    WatchedNameRemoved,
    Removed,
    ReplacedByRename,
    RenamedAway,
    RemovedAndMadeAgain,
    DirectoryRenamed,
}

impl Case {
    fn apply(self, dir: &Path) -> io::Result<()> {
        let [f, g] = [dir.join("f"), dir.join("g")];
        match self {
            Self::SecondNameRemoved => fs::hard_link(&f, &g).and_then(|()| fs::remove_file(&g)),
            Self::SecondNameRenamed => fs::rename(&g, f.with_extension("h")),
            Self::WatchedNameRemoved => fs::hard_link(&f, &g).and_then(|()| fs::remove_file(&f)),
            Self::Removed => fs::remove_file(&f),
            Self::ReplacedByRename => fs::write(&g, "y").and_then(|()| fs::rename(&g, &f)),
            Self::RenamedAway => fs::rename(&f, &g),
            Self::RemovedAndMadeAgain => fs::remove_file(&f).and_then(|()| fs::write(&f, "y")),
            Self::DirectoryRenamed => fs::rename(dir, dir.with_extension("renamed")),
        }
    }
}

/// Each case on a file of its own, watched for `content` and `metadata`: another name's removal or
/// rename is a link note, and every case in which the name no longer holds the file is its departure
/// — but a directory renamed above it, which raises no note on the file at all.
#[test]
fn a_delete_or_rename_is_a_departure_only_where_the_name_no_longer_holds_the_file() {
    let removed = Some(FsEvent::Gone(Departure::Removed));
    let cases = [
        (Case::SecondNameRemoved, Some(FsEvent::Changed(ClassSet::METADATA))),
        (Case::SecondNameRenamed, Some(FsEvent::Changed(ClassSet::METADATA))),
        (Case::WatchedNameRemoved, removed),
        (Case::Removed, removed),
        (Case::ReplacedByRename, removed),
        (Case::RenamedAway, Some(FsEvent::Gone(Departure::Renamed))),
        (Case::RemovedAndMadeAgain, removed),
        (Case::DirectoryRenamed, None),
    ];
    let temp_dir = tempfile::tempdir().unwrap();
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let staged: Vec<_> = (0..)
        .zip(&cases)
        .map(|(index, &(case, expected))| {
            let dir = temp_dir.path().join(format!("d{index}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("f"), "x").unwrap();
            if matches!(case, Case::SecondNameRenamed) {
                fs::hard_link(dir.join("f"), dir.join("g")).unwrap();
            }
            let resource = key(index + 1);
            let placed = watcher.watch(
                resource,
                &Arc::from(dir.join("f")),
                ClassSet::CONTENT | ClassSet::METADATA,
            );
            assert!(matches!(placed, WatchOutcome::Placed(_)), "{case:?}: {placed:?}");
            (case, dir, resource, expected)
        })
        .collect();
    let quiet = drain_for(&mut watcher, Duration::from_millis(100));
    assert!(quiet.is_empty(), "the watches alone raised {quiet:?}");

    for (case, dir, ..) in &staged {
        case.apply(dir).unwrap_or_else(|e| panic!("{case:?}: {e}"));
    }
    let drawn = drain_for(&mut watcher, Duration::from_millis(300));
    let wrong: Vec<_> = staged
        .iter()
        .filter_map(|&(case, _, resource, expected)| {
            let got: Vec<FsEvent> =
                drawn.iter().filter(|(r, _)| *r == resource).map(|&(_, event)| event).collect();
            (got != Vec::from_iter(expected)).then_some((case, expected, got))
        })
        .collect();
    assert!(wrong.is_empty(), "(case, expected, drawn): {wrong:#?}");
}

/// A delete whose look at the name fails keeps its word: the file's directory made unreadable once
/// the file is removed, the look cannot tell where the file is, and the removal is its departure.
#[test]
fn a_delete_whose_look_fails_is_a_departure() {
    let temp_dir = tempfile::tempdir().unwrap();
    let dir = temp_dir.path().join("d");
    fs::create_dir(&dir).unwrap();
    let f = dir.join("f");
    fs::write(&f, "x").unwrap();
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = key(1);
    let placed =
        watcher.watch(resource, &Arc::from(f.as_path()), ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");

    fs::remove_file(&f).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let drawn = drain_for(&mut watcher, Duration::from_millis(300));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(drawn, [(resource, FsEvent::Gone(Departure::Removed))]);
}
