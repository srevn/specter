//! A watched file's departure on inotify: a delete-self always is one; a move-self, or the attribute
//! record a name unlinked under a held inode raises alone, is one only where the name no longer holds
//! the file. Mirror of `kqueue_departures.rs`. Linux only.

#![cfg(target_os = "linux")]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatcherEvent};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
            WatcherEvent::Overflow { scope } => panic!("nine files overflowed: {scope:?}"),
        }));
    }
    out
}

/// A file made in `dir` under each of `names`, the first watched under `events`.
fn watched(
    w: &mut InotifyWatcher, slots: &mut SlotMap<ResourceId, ()>, dir: &Path, names: &[&str],
    events: ClassSet,
) -> ResourceId {
    fs::create_dir(dir).unwrap();
    fs::write(dir.join(names[0]), "x").unwrap();
    for name in &names[1..] {
        fs::hard_link(dir.join(names[0]), dir.join(name)).unwrap();
    }
    let r = slots.insert(());
    let placed = w.watch(r, &Arc::from(dir.join(names[0])), events);
    assert!(matches!(placed, WatchOutcome::Placed(_)), "{}: {placed:?}", dir.display());
    r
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
    let tmp = tempfile::tempdir().unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut slots = SlotMap::<ResourceId, ()>::with_key();
    let watched: Vec<_> = cases
        .iter()
        .enumerate()
        .map(|(i, &(case, expected))| {
            let dir = tmp.path().join(format!("d{i}"));
            let names: &[&str] =
                if matches!(case, Case::SecondNameRenamed) { &["f", "g"] } else { &["f"] };
            let r = watched(&mut w, &mut slots, &dir, names, events);
            (case, dir, r, expected[column])
        })
        .collect();
    // A clock tick past the watches' stats: a link made and removed moves only the status change
    // time, which a kernel that stamps by the tick moves no sooner.
    let quiet = drain_for(&mut w, Duration::from_millis(100));
    assert!(quiet.is_empty(), "the watches alone raised {quiet:?}");

    let _held: Vec<File> = watched
        .iter()
        .filter_map(|(case, dir, ..)| case.apply(dir).unwrap_or_else(|e| panic!("{case:?}: {e}")))
        .collect();
    let drawn = drain_for(&mut w, Duration::from_millis(300));
    let wrong: Vec<_> = watched
        .iter()
        .filter_map(|&(case, _, r, expected)| {
            let got: Vec<FsEvent> =
                drawn.iter().filter(|(slot, _)| *slot == r).map(|&(_, event)| event).collect();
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
    let tmp = tempfile::tempdir().unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut slots = SlotMap::<ResourceId, ()>::with_key();
    let both = ClassSet::CONTENT | ClassSet::METADATA;
    let [chmodded, moved] = [tmp.path().join("chmodded"), tmp.path().join("moved")];
    let r_chmodded = watched(&mut w, &mut slots, &chmodded, &["f"], both);
    let r_moved = watched(&mut w, &mut slots, &moved, &["f", "g"], both);
    let _ = drain_for(&mut w, Duration::from_millis(100));

    fs::set_permissions(chmodded.join("f"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(moved.join("g"), moved.join("h")).unwrap();
    for dir in [&chmodded, &moved] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
    }
    let mut drawn = drain_for(&mut w, Duration::from_millis(300));
    for dir in [&chmodded, &moved] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    drawn.sort_by_key(|&(r, _)| r != r_chmodded);
    assert_eq!(
        drawn,
        [(r_chmodded, FsEvent::Changed(both)), (r_moved, FsEvent::Gone(Departure::Renamed))]
    );
}
