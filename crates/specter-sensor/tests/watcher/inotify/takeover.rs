//! One slot's add reaching another slot's watch: inotify keeps one watch an inode, whatever names
//! it has, so an add through a second link to a watched inode hands back the watch of the slot that
//! holds it — as does an add at a name the watched inode has just been moved to.

use crate::drain_for;
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, WatchFailure, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatchCount, Watcher, WatcherEvent};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn path(temp_dir: &TempDir, name: &str) -> Arc<Path> {
    Arc::from(temp_dir.path().join(name))
}

/// A watched file renamed onto a name another slot asks for: the add hands back the renamed file's
/// watch, whose name no longer holds it, and the asker takes it over — whether the old slot's release
/// lands after the ask or before it. Writes to the file reach the asker, and the old slot, let go,
/// is told nothing.
#[test]
fn a_watch_whose_inode_left_its_name_for_another_is_taken_over_in_either_order() {
    for release_first in [false, true] {
        let temp_dir = TempDir::new().unwrap();
        let (a, b) = (path(&temp_dir, "a"), path(&temp_dir, "b"));
        std::fs::write(&a, "x").unwrap();
        let mut watcher = InotifyWatcher::new().unwrap();
        let (resource_a, resource_b) = (key(1), key(2));
        assert!(matches!(
            watcher.watch(resource_a, &a, ClassSet::CONTENT),
            WatchOutcome::Placed(_)
        ));
        std::fs::rename(&a, &b).unwrap();
        let _ = drain_for(&mut watcher, Duration::from_millis(100));

        if release_first {
            watcher.unwatch(resource_a);
        }
        let asked = watcher.watch(resource_b, &b, ClassSet::CONTENT);
        assert!(
            matches!(asked, WatchOutcome::Placed(_)),
            "release first: {release_first}; {asked:?}"
        );
        watcher.unwatch(resource_a);

        std::fs::write(&b, "y").unwrap();
        let out = drain_for(&mut watcher, Duration::from_millis(300));
        assert!(
            out.iter().any(|(resource, event)| {
                *resource == resource_b
                    && matches!(event, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
            }),
            "release first: {release_first}; {out:?}"
        );
        assert!(
            out.iter().all(|(resource, _)| *resource != resource_a),
            "release first: {release_first}; {out:?}"
        );
    }
}

/// A takeover from a slot whose departure is still queued, undrained, on the watch it loses: that
/// slot is told it at the next drain. The queued move-self is read on the watch's new slot, whose
/// name holds the inode: another name's move, a link note, which a content watch does not hear.
#[test]
fn a_slot_whose_watch_is_taken_over_is_told_its_departure() {
    let temp_dir = TempDir::new().unwrap();
    let (a, b) = (path(&temp_dir, "a"), path(&temp_dir, "b"));
    std::fs::write(&a, "x").unwrap();
    std::fs::write(&b, "y").unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let (resource_a, resource_b) = (key(1), key(2));
    assert!(matches!(watcher.watch(resource_a, &a, ClassSet::CONTENT), WatchOutcome::Placed(_)));
    assert!(matches!(watcher.watch(resource_b, &b, ClassSet::CONTENT), WatchOutcome::Placed(_)));
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    std::fs::rename(&a, &b).unwrap();
    let asked = watcher.watch(resource_b, &b, ClassSet::CONTENT);
    assert!(matches!(asked, WatchOutcome::Placed(_)), "{asked:?}");

    let out = drain_for(&mut watcher, Duration::from_millis(300));
    assert_eq!(out, [(resource_a, FsEvent::Gone(Departure::Renamed))]);
}

/// A takeover where nothing is queued, the inode's name left above its watch by an ancestor's rename,
/// owes the old slot its departure, and says so until a drain hands it over.
#[test]
fn a_takeover_with_nothing_queued_owes_the_old_slot_its_departure() {
    let temp_dir = TempDir::new().unwrap();
    std::fs::create_dir(temp_dir.path().join("p")).unwrap();
    let (a, b) = (path(&temp_dir, "p/a"), path(&temp_dir, "q/a"));
    std::fs::write(&a, "x").unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let (resource_a, resource_b) = (key(1), key(2));
    assert!(matches!(watcher.watch(resource_a, &a, ClassSet::CONTENT), WatchOutcome::Placed(_)));
    std::fs::rename(temp_dir.path().join("p"), temp_dir.path().join("q")).unwrap();
    assert!(!watcher.owes(), "nothing is owed before the takeover");

    let asked = watcher.watch(resource_b, &b, ClassSet::CONTENT);
    assert!(matches!(asked, WatchOutcome::Placed(_)), "{asked:?}");
    assert!(watcher.owes(), "the takeover owes the old slot its departure");
    let mut drained = Vec::new();
    assert_eq!(watcher.drain_ready(&mut drained).expect("drain"), 0, "no record was queued");
    assert!(
        matches!(
            &drained[..],
            [WatcherEvent::Fs { resource, event: FsEvent::Gone(Departure::Renamed) }]
                if *resource == resource_a
        ),
        "{drained:?}"
    );
    assert!(!watcher.owes(), "the drain handed it over");
}

/// A second link to a watched inode is refused, holding no watch, and the inode's watch keeps the
/// mask of the slot that holds it: the asker's add replaced it, and it is given back.
#[test]
fn a_second_link_is_refused_and_the_watch_keeps_its_mask() {
    let temp_dir = TempDir::new().unwrap();
    let (a, b) = (path(&temp_dir, "a"), path(&temp_dir, "b"));
    std::fs::write(&a, "x").unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let (resource_a, resource_b) = (key(1), key(2));
    let both = ClassSet::CONTENT | ClassSet::METADATA;
    assert!(matches!(watcher.watch(resource_a, &a, both), WatchOutcome::Placed(_)));
    let refused = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EEXIST });
    assert_eq!(watcher.watch(resource_b, &b, ClassSet::CONTENT), refused);
    assert_eq!(
        watcher.count(),
        WatchCount { held: 1, share: None },
        "one watch, and no share kept"
    );

    std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = drain_for(&mut watcher, Duration::from_millis(300));
    assert!(
        out.iter().any(|(resource, event)| {
            *resource == resource_a
                && matches!(event, FsEvent::Changed(c) if c.contains(ClassSet::METADATA))
        }),
        "{out:?}"
    );
}
