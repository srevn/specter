//! What an inotify record says alone, of a watched file whose name cannot be looked at. What takes
//! a file from its name, on every kernel, is `departures`'.

use crate::departures::watched;
use crate::drain_for;
use specter_core::{ClassSet, Departure, FsEvent};
use specter_sensor::InotifyWatcher;
use specter_sensor::testkit::ModeGuard;
use std::fs;
use std::os::unix::fs::PermissionsExt;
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
