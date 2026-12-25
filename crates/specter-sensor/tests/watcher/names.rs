//! One file under several watched names, at once or one after another as it is renamed: each name's
//! slot is told what its own classes hear, by a look at its own name. A kqueue slot opens a
//! descriptor of its own; inotify keeps one watch an inode, by which each slot hears.

use crate::{changed_in, drain_for, watcher};
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchOutcome};
use specter_sensor::{DefaultWatcher, FsWatcher, Watcher};
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const CONTENT: ClassSet = ClassSet::CONTENT;
const METADATA: ClassSet = ClassSet::METADATA;

fn path(temp_dir: &TempDir, name: &str) -> Arc<Path> {
    Arc::from(temp_dir.path().join(name))
}

/// Put `slot`'s watch at `path` for `events`: placed there, where the slot held none or one on
/// another object.
fn place(watcher: &mut DefaultWatcher, slot: ResourceId, path: &Arc<Path>, events: ClassSet) {
    let asked = watcher.watch(slot, path, events);
    assert!(matches!(asked, WatchOutcome::Placed(_)), "{}: {asked:?}", path.display());
}

/// What `watcher` tells from here on, by slot: each kernel queues the notes of one change in an order
/// of its own.
fn told(watcher: &mut DefaultWatcher) -> Vec<(ResourceId, FsEvent)> {
    let mut told = drain_for(watcher, Duration::from_millis(100));
    told.sort_by_key(|&(slot, _)| slot);
    told
}

/// A write that truncates nothing: on kqueue a truncation is an attribute note as well.
fn append(path: &Path) {
    OpenOptions::new().append(true).open(path).unwrap().write_all(b"y").unwrap();
}

/// A watched file renamed, and asked for at its new name: that name's slot is placed on it and hears
/// it, whether the old name's slot lets go before the ask or after it; and the old one, let go, is
/// told nothing more.
#[test]
fn a_renamed_file_is_heard_at_its_new_name_whenever_the_old_one_lets_go() {
    for let_go_first in [false, true] {
        let temp_dir = TempDir::new().unwrap();
        let (old, new) = (path(&temp_dir, "old"), path(&temp_dir, "new"));
        let (old_slot, new_slot) = (key(1), key(2));
        fs::write(&old, "x").unwrap();
        let mut watcher = watcher();
        place(&mut watcher, old_slot, &old, CONTENT);
        fs::rename(&old, &new).unwrap();
        assert_eq!(told(&mut watcher), [(old_slot, FsEvent::Gone(Departure::Renamed))]);

        if let_go_first {
            watcher.unwatch(old_slot);
        }
        place(&mut watcher, new_slot, &new, CONTENT);
        assert_eq!(told(&mut watcher), [], "a departure is told once, and an ask tells none");
        watcher.unwatch(old_slot);
        append(&new);
        let heard = [(new_slot, FsEvent::Changed(CONTENT))];
        assert_eq!(told(&mut watcher), heard, "let go first: {let_go_first}");
    }
}

/// A watched file renamed over another's name, whose slot is asked again before any drain: that slot
/// is placed on the file that took its name, and the departure still queued is told to the name the
/// file left, alone.
#[test]
fn a_departure_queued_as_its_file_is_placed_at_another_name_is_told_to_the_name_it_left() {
    let temp_dir = TempDir::new().unwrap();
    let (old, new) = (path(&temp_dir, "old"), path(&temp_dir, "new"));
    let mut watcher = watcher();
    for (slot, path) in [(key(1), &old), (key(2), &new)] {
        fs::write(path, "x").unwrap();
        place(&mut watcher, slot, path, CONTENT);
    }
    assert_eq!(told(&mut watcher), [], "the watches alone");

    fs::rename(&old, &new).unwrap();
    place(&mut watcher, key(2), &new, CONTENT);
    assert_eq!(told(&mut watcher), [(key(1), FsEvent::Gone(Departure::Renamed))]);
}

/// A file whose name left it by an ancestor's rename, asked for at the name it has now: no kernel
/// tells the old name of that, and neither does the watcher, which owes no word of its own making.
#[test]
fn a_name_left_by_an_ancestors_rename_is_told_nothing_of_it() {
    let temp_dir = TempDir::new().unwrap();
    fs::create_dir(temp_dir.path().join("old")).unwrap();
    let (old, new) = (path(&temp_dir, "old/f"), path(&temp_dir, "new/f"));
    fs::write(&old, "x").unwrap();
    let mut watcher = watcher();
    place(&mut watcher, key(1), &old, CONTENT);
    fs::rename(temp_dir.path().join("old"), temp_dir.path().join("new")).unwrap();
    place(&mut watcher, key(2), &new, CONTENT);
    assert!(!watcher.owes());
    assert_eq!(told(&mut watcher), []);
}

/// A name asked for once its file was written, the word of that queued on another name's watch: the
/// asker is told nothing of what came before its ask, whose stat shows it.
#[test]
fn a_name_is_told_nothing_of_what_came_before_its_ask() {
    let temp_dir = TempDir::new().unwrap();
    let (first, second) = (path(&temp_dir, "first"), path(&temp_dir, "second"));
    fs::write(&first, "x").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let mut watcher = watcher();
    place(&mut watcher, key(1), &first, CONTENT);
    append(&first);
    place(&mut watcher, key(2), &second, CONTENT);
    assert_eq!(told(&mut watcher), [(key(1), FsEvent::Changed(CONTENT))]);
}

/// Two names of one file, each a slot's: each is told what its own classes hear, whichever asked
/// last and whatever the other asks for. The first name's removal is its own slot's departure and a
/// link the other lost; and that slot let go, the other hears on.
#[test]
fn two_names_of_one_file_are_each_told_what_it_does() {
    let temp_dir = TempDir::new().unwrap();
    let (first, second) = (path(&temp_dir, "first"), path(&temp_dir, "second"));
    let (first_slot, second_slot) = (key(1), key(2));
    let [content, metadata] = [CONTENT, METADATA].map(FsEvent::Changed);
    fs::write(&first, "x").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let mut watcher = watcher();
    place(&mut watcher, first_slot, &first, CONTENT);
    place(&mut watcher, second_slot, &second, METADATA);
    let one_an_inode = cfg!(target_os = "linux");
    assert_eq!(watcher.count().held, if one_an_inode { 1 } else { 2 });

    append(&second);
    assert_eq!(told(&mut watcher), [(first_slot, content)], "what the second's ask leaves out");
    fs::set_permissions(&first, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(told(&mut watcher), [(second_slot, metadata)], "what the first's does");

    let widened = watcher.watch(second_slot, &second, CONTENT | METADATA);
    assert!(matches!(widened, WatchOutcome::Kept(_)), "{widened:?}");
    fs::remove_file(&first).unwrap();
    let removed = (first_slot, FsEvent::Gone(Departure::Removed));
    assert_eq!(told(&mut watcher), [removed, (second_slot, metadata)]);
    watcher.unwatch(first_slot);
    append(&second);
    let heard = told(&mut watcher);
    assert!(
        matches!(heard[..], [(slot, event)] if slot == second_slot && changed_in(event, CONTENT))
    );

    watcher.unwatch(second_slot);
    assert_eq!(watcher.count().held, 0);
}
