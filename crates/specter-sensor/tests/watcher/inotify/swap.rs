//! A watched name whose object is replaced by one of another kind: the slot's watch is on the old
//! inode, and asking again puts it on what the name holds now.

use specter_core::testkit::key;
use specter_core::{ClassSet, EntryStat, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

#[test]
fn a_slot_asked_again_after_its_directory_became_a_file_is_placed_on_the_file() {
    let temp_dir = TempDir::new().unwrap();
    let anchor: Arc<Path> = Arc::from(temp_dir.path().join("anchor"));
    std::fs::create_dir(&anchor).unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let resource = key(1);
    let first = watcher.watch(resource, &anchor, ClassSet::STRUCTURE);
    assert!(matches!(first, WatchOutcome::Placed(EntryStat::Dir(_))), "{first:?}");

    std::fs::remove_dir(&anchor).unwrap();
    std::fs::write(&anchor, "now a file").unwrap();
    let file = EntryStat::from_metadata(&std::fs::symlink_metadata(&anchor).unwrap());

    assert_eq!(
        watcher.watch(resource, &anchor, ClassSet::STRUCTURE),
        WatchOutcome::Placed(file.unwrap())
    );
}
