//! A slot asked again where a look finds the object its watch is on: the watch is kept with no add
//! where the kernel is known to hear by it all that is asked. A file the daemon may no longer read
//! tells the two apart, for the kernel refuses an add there.
//!
//! The look tells an inode by its number, which ext4 hands to the next file made: run there, a file
//! made again proves that a watch whose inode is gone is not taken for one on its successor. Where
//! a volume hands no number on, that test passes for want of its subject, and says so.

use crate::drain_for;
use specter_core::testkit::key;
use specter_core::{ClassSet, FsEvent, WatchFailure, WatchOutcome};
use specter_sensor::testkit::ModeGuard;
use specter_sensor::{InotifyWatcher, Watcher};
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const CONTENT: ClassSet = ClassSet::CONTENT;
const METADATA: ClassSet = ClassSet::METADATA;

pub(super) fn append(path: &Path) {
    OpenOptions::new().append(true).open(path).unwrap().write_all(b"y").unwrap();
}

/// The file at `path` removed, and another made there: whether under its number.
pub(super) fn made_again(path: &Path) -> bool {
    let number = || fs::symlink_metadata(path).unwrap().ino();
    let old = number();
    fs::remove_file(path).unwrap();
    fs::write(path, "made again").unwrap();
    number() == old
}

/// What a descriptor is known to hear is what its adds have asked for, whichever name's slot asked
/// and whatever a slot gave up since: an ask for that is kept with no add. One for what no add has
/// asked for wants one: where that is refused, so is the ask, the slot hearing what it did; and where
/// it is answered the slot's own watch is kept, for what is asked now.
#[test]
fn a_watch_is_kept_for_what_its_descriptor_is_known_to_hear() {
    let temp_dir = TempDir::new().unwrap();
    let [first, second, alone]: [Arc<Path>; 3] =
        ["first", "second", "alone"].map(|name| Arc::from(temp_dir.path().join(name)));
    fs::write(&first, "x").unwrap();
    fs::hard_link(&first, &second).unwrap();
    fs::write(&alone, "x").unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    for (slot, path, events) in
        [(1, &first, CONTENT), (2, &second, METADATA), (3, &alone, METADATA)]
    {
        let placed = watcher.watch(key(slot), path, events);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");
    }
    let _closed = [ModeGuard::set(&first, 0o200), ModeGuard::set(&alone, 0o200)];
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    for events in [METADATA, CONTENT] {
        let kept = watcher.watch(key(1), &first, events);
        assert!(matches!(kept, WatchOutcome::Kept(_)), "{events:?}, given up or not: {kept:?}");
    }
    let kept = watcher.watch(key(2), &second, CONTENT);
    assert!(matches!(kept, WatchOutcome::Kept(_)), "by the first name's add: {kept:?}");
    let refused = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EACCES });
    assert_eq!(watcher.watch(key(3), &alone, CONTENT), refused, "by no add");

    append(&second);
    let content = FsEvent::Changed(CONTENT);
    let told = drain_for(&mut watcher, Duration::from_millis(100));
    assert_eq!(told, [(key(1), content), (key(2), content)]);
    fs::set_permissions(&alone, Permissions::from_mode(0o600)).unwrap();
    let told = drain_for(&mut watcher, Duration::from_millis(100));
    assert_eq!(told, [(key(3), FsEvent::Changed(METADATA))]);

    let kept = watcher.watch(key(3), &alone, CONTENT);
    assert!(matches!(kept, WatchOutcome::Kept(_)), "by its own add: {kept:?}");
    append(&alone);
    assert_eq!(drain_for(&mut watcher, Duration::from_millis(100)), [(key(3), content)]);
}

/// A watched file removed and made again at its name, nothing drained between, and asked for: the
/// watch is placed on the new file, which it hears, whatever number that took.
#[test]
fn a_file_made_again_under_its_number_is_placed_anew() {
    let temp_dir = TempDir::new().unwrap();
    let path: Arc<Path> = Arc::from(temp_dir.path().join("f"));
    fs::write(&path, "x").unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let first = watcher.watch(key(1), &path, CONTENT);
    assert!(matches!(first, WatchOutcome::Placed(_)), "{first:?}");
    let mut handed_on = 0;
    for round in 0..50 {
        handed_on += usize::from(made_again(&path));
        let asked = watcher.watch(key(1), &path, CONTENT);
        assert!(matches!(asked, WatchOutcome::Placed(_)), "round {round}: {asked:?}");
        append(&path);
        let told = drain_for(&mut watcher, Duration::from_millis(10));
        assert_eq!(told, [(key(1), FsEvent::Changed(CONTENT))], "round {round}");
    }
    eprintln!("the number was handed on in {handed_on} rounds of 50");
}
