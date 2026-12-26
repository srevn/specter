//! What an inotify record says of a watched file where the look it is judged by cannot be taken, or
//! comes before the name has gone. What takes a file from its name, on every kernel, is
//! `departures`'.

use crate::departures::watched;
use crate::{PATIENCE, drain_for, queued};
use nix::sched::{CpuSet, sched_getcpu, sched_setaffinity};
use nix::unistd::Pid;
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, LookOutcome, WatchOutcome};
use specter_sensor::testkit::ModeGuard;
use specter_sensor::{FsWatcher, InotifyWatcher, Watcher};
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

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
    let _closed = [&chmodded, &moved].map(|dir| ModeGuard::set(dir, 0o000));
    let mut drawn = drain_for(&mut watcher, Duration::from_millis(300));
    drawn.sort_by_key(|&(resource, _)| resource != chmodded_resource);
    assert_eq!(
        drawn,
        [
            (chmodded_resource, FsEvent::Changed(both)),
            (moved_resource, FsEvent::Gone(Departure::Renamed))
        ]
    );
}

/// A file unlinked on the one processor its watcher sleeps on, held open by a reader or keeping
/// another name, is told removed as its record wakes the watcher, and its name is found to hold
/// nothing by the look the engine takes on that word. The kernel raises the record before the name
/// goes; one that preempts runs the thread it wakes at once, a round in ten finding the file there
/// still. One that does not preempt passes this for want of its subject.
#[test]
fn an_unlink_that_wakes_its_watcher_is_told_once_the_name_has_gone() {
    let mut processor = CpuSet::new();
    processor.set(sched_getcpu().unwrap()).unwrap();
    sched_setaffinity(Pid::from_raw(0), &processor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let file: Arc<Path> = Arc::from(temp_dir.path().join("file"));
    let other = temp_dir.path().join("other");
    let mut watcher = InotifyWatcher::new().unwrap();
    for round in 0..200 {
        fs::write(&file, "x").unwrap();
        let holder = (round % 2 == 0).then(|| File::open(&file).unwrap());
        if holder.is_none() {
            let _ = fs::remove_file(&other);
            fs::hard_link(&file, &other).unwrap();
        }
        let placed = watcher.watch(key(1), &file, ClassSet::CONTENT);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "round {round}: {placed:?}");

        let remover = thread::spawn({
            let file = Arc::clone(&file);
            move || {
                // The watcher sleeps by then.
                thread::sleep(Duration::from_micros(300));
                fs::remove_file(file).unwrap();
            }
        });
        assert!(queued(&watcher, PATIENCE), "round {round}");
        let told = drain_for(&mut watcher, Duration::ZERO);
        let found = watcher.look(&file);
        remover.join().unwrap();

        assert_eq!(told, [(key(1), FsEvent::Gone(Departure::Removed))], "round {round}");
        assert_eq!(found, LookOutcome::Vanished, "round {round}");
        assert_eq!(watcher.count().held, 0, "round {round}");
    }
}
