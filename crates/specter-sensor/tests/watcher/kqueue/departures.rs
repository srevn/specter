//! What a kqueue note says alone, of a watched file whose name cannot be looked at. What takes a
//! file from its name, on every kernel, is `departures`'.

use crate::departures::watched;
use crate::drain_for;
use specter_core::{ClassSet, Departure, FsEvent};
use specter_sensor::KqueueWatcher;
use specter_sensor::testkit::ModeGuard;
use std::fs;
use std::time::Duration;

/// A delete whose look at the name fails keeps its word: the file's directory made unreadable once
/// the file is removed, the look cannot tell where the file is, and the removal is its departure.
#[test]
fn a_delete_whose_look_fails_is_a_departure() {
    let temp_dir = tempfile::tempdir().unwrap();
    let dir = temp_dir.path().join("d");
    let mut watcher = KqueueWatcher::new(usize::MAX).unwrap();
    let resource = watched(&mut watcher, 1, &dir, &["f"], ClassSet::CONTENT | ClassSet::METADATA);

    fs::remove_file(dir.join("f")).unwrap();
    let _closed = ModeGuard::set(&dir, 0o000);
    let drawn = drain_for(&mut watcher, Duration::from_millis(300));
    assert_eq!(drawn, [(resource, FsEvent::Gone(Departure::Removed))]);
}
