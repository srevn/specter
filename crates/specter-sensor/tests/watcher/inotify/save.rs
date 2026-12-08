//! Atomic save: `cp file file.tmp; mv file.tmp file` replaces the destination file's inode
//! atomically. The watched file's old inode is unlinked → terminal [`FsEvent`] (`Removed` or
//! `Renamed`); the watched parent dir sees a `structure` change (the kernel emits `IN_MOVED_TO` on
//! the rename's destination component, which the translator routes through `IN_CREATE | IN_DELETE |
//! IN_MOVED_FROM | IN_MOVED_TO` → a `structure` change).

use crate::{PATIENCE, drain};
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

#[test]
fn atomic_save_emits_terminal_on_old_inode_and_structure_on_dir() {
    let temp_dir = TempDir::new().unwrap();
    let target: Arc<Path> = Arc::from(temp_dir.path().join("main.c"));
    let staging = temp_dir.path().join("main.c.tmp");
    std::fs::write(&target, "v1").unwrap();

    let mut watcher = InotifyWatcher::new().unwrap();
    let dir_resource = key(1);
    let file_resource = key(2);

    // Dir watch needs STRUCTURE so the kernel registers `IN_CREATE | IN_DELETE | IN_MOVED_FROM |
    // IN_MOVED_TO` on the directory and a child rename produces a `structure` change. The file watch
    // can stay with EMPTY events: the identity floor (`IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT`)
    // covers the terminal event we assert on for the file's old inode.
    let dir: Arc<Path> = Arc::from(temp_dir.path());
    let dir_watch = watcher.watch(dir_resource, &dir, ClassSet::STRUCTURE);
    assert!(matches!(dir_watch, WatchOutcome::Placed(_)), "watch dir: {dir_watch:?}");
    let file_watch = watcher.watch(file_resource, &target, ClassSet::EMPTY);
    assert!(matches!(file_watch, WatchOutcome::Placed(_)), "watch file: {file_watch:?}");

    // Atomic save: write staging file, then rename over target.
    std::fs::write(&staging, "v2 with more content").unwrap();
    std::fs::rename(&staging, &target).unwrap();

    drain(&mut watcher, PATIENCE, |out| {
        let file_terminal = out.iter().any(|(resource, event)| {
            *resource == file_resource
                && matches!(event, FsEvent::Gone(Departure::Removed | Departure::Renamed))
        });
        let dir_changed = out.iter().any(|(resource, event)| {
            *resource == dir_resource
                && matches!(event, FsEvent::Changed(c) if c.contains(ClassSet::STRUCTURE))
        });
        file_terminal && dir_changed
    })
    .expect("missing terminal-on-file or structure-change-on-dir");
}
