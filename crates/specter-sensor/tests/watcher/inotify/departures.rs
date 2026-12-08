//! A watched file's departure on inotify: a delete-self always is one; a move-self, or the attribute
//! record a name unlinked under a held inode raises alone, is one only where the name no longer holds
//! the file.

use crate::drain_for;
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher};
use std::fs::{self, File, OpenOptions};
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
    /// A second name, made before the watch, renamed.
    SecondNameRenamed,
    /// A second name made, and the watched one removed.
    WatchedNameRemoved,
    Removed,
    /// Removed while a writer holds it open, across the drain.
    RemovedWhileHeld,
    ReplacedByRename,
    RenamedAway,
    RemovedAndMadeAgain,
    DirectoryRenamed,
}

impl Case {
    /// Do the case to `dir`'s `f`, handing back what must stay open until the drain.
    fn apply(self, dir: &Path) -> io::Result<Option<File>> {
        let [f, g] = [dir.join("f"), dir.join("g")];
        match self {
            Self::SecondNameRemoved => fs::hard_link(&f, &g).and_then(|()| fs::remove_file(&g)),
            Self::SecondNameRenamed => fs::rename(&g, f.with_extension("h")),
            Self::WatchedNameRemoved => fs::hard_link(&f, &g).and_then(|()| fs::remove_file(&f)),
            Self::Removed => fs::remove_file(&f),
            Self::RemovedWhileHeld => {
                let holder = OpenOptions::new().write(true).open(&f)?;
                return fs::remove_file(&f).map(|()| Some(holder));
            }
            Self::ReplacedByRename => fs::write(&g, "y").and_then(|()| fs::rename(&g, &f)),
            Self::RenamedAway => fs::rename(&f, &g),
            Self::RemovedAndMadeAgain => fs::remove_file(&f).and_then(|()| fs::write(&f, "y")),
            Self::DirectoryRenamed => fs::rename(dir, dir.with_extension("renamed")),
        }
        .map(|()| None)
    }
}

/// A file made in `dir` under each of `names`, the first watched under `events` as slot `slot`, whose
/// key it returns.
fn watched(
    watcher: &mut InotifyWatcher, slot: u64, dir: &Path, names: &[&str], events: ClassSet,
) -> ResourceId {
    fs::create_dir(dir).unwrap();
    fs::write(dir.join(names[0]), "x").unwrap();
    for name in &names[1..] {
        fs::hard_link(dir.join(names[0]), dir.join(name)).unwrap();
    }
    let resource = key(slot);
    let placed = watcher.watch(resource, &Arc::from(dir.join(names[0])), events);
    assert!(matches!(placed, WatchOutcome::Placed(_)), "{}: {placed:?}", dir.display());
    resource
}

/// Each case on a file of its own, under `events`, against the cases' `column`: another name's
/// removal or move is a link note, and every case in which the name no longer holds the file is its
/// departure — but a directory renamed above it, which raises nothing on the file.
fn run_the_cases(events: ClassSet, column: usize) {
    let removed = Some(FsEvent::Gone(Departure::Removed));
    let link_note = [None, Some(FsEvent::Changed(ClassSet::METADATA))];
    let cases = [
        (Case::SecondNameRemoved, link_note),
        (Case::SecondNameRenamed, link_note),
        (Case::WatchedNameRemoved, [removed; 2]),
        (Case::Removed, [removed; 2]),
        (Case::RemovedWhileHeld, [removed; 2]),
        (Case::ReplacedByRename, [removed; 2]),
        (Case::RenamedAway, [Some(FsEvent::Gone(Departure::Renamed)); 2]),
        (Case::RemovedAndMadeAgain, [removed; 2]),
        (Case::DirectoryRenamed, [None; 2]),
    ];
    let temp_dir = tempfile::tempdir().unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let staged: Vec<_> = (0..)
        .zip(&cases)
        .map(|(index, &(case, expected))| {
            let dir = temp_dir.path().join(format!("d{index}"));
            let names: &[&str] =
                if matches!(case, Case::SecondNameRenamed) { &["f", "g"] } else { &["f"] };
            let resource = watched(&mut watcher, index + 1, &dir, names, events);
            (case, dir, resource, expected[column])
        })
        .collect();
    // A clock tick past the watches' stats: a link made and removed moves only the status change
    // time, which a kernel that stamps by the tick moves no sooner.
    let quiet = drain_for(&mut watcher, Duration::from_millis(100));
    assert!(quiet.is_empty(), "the watches alone raised {quiet:?}");

    let _held: Vec<File> = staged
        .iter()
        .filter_map(|(case, dir, ..)| case.apply(dir).unwrap_or_else(|e| panic!("{case:?}: {e}")))
        .collect();
    let drawn = drain_for(&mut watcher, Duration::from_millis(300));
    let wrong: Vec<_> = staged
        .iter()
        .filter_map(|&(case, _, resource, expected)| {
            let got: Vec<FsEvent> =
                drawn.iter().filter(|(r, _)| *r == resource).map(|&(_, event)| event).collect();
            (got != Vec::from_iter(expected)).then_some((case, expected, got))
        })
        .collect();
    assert!(wrong.is_empty(), "under {events:?}, (case, expected, drawn): {wrong:#?}");
}

#[test]
fn a_departure_is_told_only_where_the_name_no_longer_holds_the_file_under_content() {
    run_the_cases(ClassSet::CONTENT, 0);
}

#[test]
fn a_departure_is_told_only_where_the_name_no_longer_holds_the_file_under_content_and_metadata() {
    run_the_cases(ClassSet::CONTENT | ClassSet::METADATA, 1);
}

/// A look that fails keeps each record's word: the file's directory made unreadable after a chmod,
/// its attribute record is an attribute change, judged as though everything moved; after another
/// name's move, its move-self is its departure.
#[test]
fn a_record_whose_look_fails_keeps_its_word() {
    let temp_dir = tempfile::tempdir().unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let both = ClassSet::CONTENT | ClassSet::METADATA;
    let [chmodded, moved] = [temp_dir.path().join("chmodded"), temp_dir.path().join("moved")];
    let chmodded_resource = watched(&mut watcher, 1, &chmodded, &["f"], both);
    let moved_resource = watched(&mut watcher, 2, &moved, &["f", "g"], both);
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    fs::set_permissions(chmodded.join("f"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(moved.join("g"), moved.join("h")).unwrap();
    for dir in [&chmodded, &moved] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
    }
    let mut drawn = drain_for(&mut watcher, Duration::from_millis(300));
    for dir in [&chmodded, &moved] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    drawn.sort_by_key(|&(resource, _)| resource != chmodded_resource);
    assert_eq!(
        drawn,
        [
            (chmodded_resource, FsEvent::Changed(both)),
            (moved_resource, FsEvent::Gone(Departure::Renamed))
        ]
    );
}
