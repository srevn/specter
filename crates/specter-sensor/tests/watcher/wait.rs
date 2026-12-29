//! What the watcher's descriptor tells whoever waits on it, whichever kernel holds the queue.

use crate::{PATIENCE, queued, watcher};
use specter_core::testkit::key;
use specter_core::{ClassSet, WatchOutcome};
use specter_sensor::{FsWatcher, Watcher};
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

/// The descriptor is ready from a record to the drain that takes it, asked about meanwhile or not,
/// and no longer; and so again at the next.
#[test]
fn the_descriptor_is_ready_from_a_record_to_the_drain_that_takes_it() {
    let temp_dir = TempDir::new().unwrap();
    let mut watcher = watcher();
    let placed = watcher.watch(key(1), &Arc::from(temp_dir.path()), ClassSet::STRUCTURE);
    assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");
    assert!(!queued(&watcher, Duration::ZERO), "nothing has come");
    for name in ["a", "b"] {
        fs::write(temp_dir.path().join(name), "x").unwrap();
        assert!(queued(&watcher, PATIENCE), "{name} is told of");
        assert!(queued(&watcher, Duration::ZERO), "{name}'s record stands");
        let mut events = Vec::new();
        assert!(watcher.drain_ready(&mut events).unwrap() > 0, "{name}'s record is read");
        assert!(!queued(&watcher, Duration::ZERO), "{name}'s record is gone: {events:?}");
    }
}
