//! A kqueue watch holds a descriptor, and the watcher answers `Failed(Pressure)` for want of one:
//! past its share, before it opens anything, and past the process's open-file limit, where the kernel
//! refuses the open with `EMFILE` or `ENFILE`.
//!
//! The lowered rlimit is the process's; nextest runs each test in a process of its own.

use nix::sys::resource::{Resource, setrlimit};
use specter_core::testkit::key;
use specter_core::{ClassSet, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher, WatchCount, WatchFailure, Watcher};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

#[test]
fn watch_eventually_returns_emfile_under_low_rlimit() {
    // Pre-create files BEFORE lowering rlimit. `std::fs::write` opens the file, which requires its
    // own fd; doing this first keeps the setup phase from itself hitting EMFILE.
    let temp_dir = TempDir::new().unwrap();
    let mut paths = Vec::with_capacity(200);
    for index in 0..200 {
        let path: Arc<Path> = Arc::from(temp_dir.path().join(format!("f{index}")));
        std::fs::write(&path, "").unwrap();
        paths.push(path);
    }

    // Lower the per-process FD ceiling. 64 leaves room for stdio (3) + the test runner's pipes +
    // the `KqueueWatcher`'s own kqueue fd + tempfile's cleanup fds, while still being tight enough
    // that ~50 successful watches exhaust the budget.
    setrlimit(Resource::RLIMIT_NOFILE, 64, 64).expect("setrlimit");

    let mut watcher = KqueueWatcher::new(usize::MAX).expect("kqueue_new under rlimit");

    let mut emfile_seen = false;
    for (number, path) in (1..).zip(&paths) {
        let resource = key(number);
        match watcher.watch(resource, path, ClassSet::EMPTY) {
            WatchOutcome::Placed(_) => {}
            outcome => {
                assert!(
                    matches!(
                        outcome,
                        WatchOutcome::Failed(WatchFailure::Pressure {
                            errno: libc::EMFILE | libc::ENFILE
                        })
                    ),
                    "expected Pressure(EMFILE|ENFILE), got {outcome:?}",
                );
                emfile_seen = true;
                break;
            }
        }
    }
    assert!(emfile_seen, "FD pressure never reached; raise probe count");

    drop(watcher);
}

/// A watcher keeps to its share: past it a slot that holds no descriptor is refused before anything
/// is opened, while a slot that holds one is kept, or bound again to another object at its name,
/// and a slot let go leaves room. It counts what it holds of the share at each turn.
#[test]
fn a_watcher_keeps_to_its_share() {
    let temp_dir = TempDir::new().unwrap();
    let path = |name: &str| -> Arc<Path> { Arc::from(temp_dir.path().join(name)) };
    for name in ["a", "b", "c", "e", "replacement", "locked"] {
        fs::write(path(name), "x").unwrap();
    }
    // Its open fails `EACCES`: only a refusal made before any open answers `Pressure` for it.
    fs::set_permissions(path("locked"), Permissions::from_mode(0o000)).unwrap();
    let mut watcher = KqueueWatcher::new(3).unwrap();
    let [resource_a, resource_b, resource_c, resource_d] = [key(1), key(2), key(3), key(4)];
    for (resource, name) in [(resource_a, "a"), (resource_b, "b"), (resource_c, "c")] {
        let placed = watcher.watch(resource, &path(name), ClassSet::CONTENT);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "{name}: {placed:?}");
    }

    let held = |held| WatchCount { held, share: Some(3) };
    assert_eq!(watcher.count(), held(3));

    let refused = watcher.watch(resource_d, &path("locked"), ClassSet::CONTENT);
    let past_its_share = WatchOutcome::Failed(WatchFailure::Pressure { errno: libc::EMFILE });
    assert_eq!(refused, past_its_share, "a new slot at the share is refused unopened");
    assert_eq!(watcher.count(), held(3), "a refused slot holds nothing");
    let kept = watcher.watch(resource_a, &path("a"), ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(kept, WatchOutcome::Kept(_)), "a moved mask at the share: {kept:?}");
    fs::rename(path("replacement"), path("b")).unwrap();
    let rebound = watcher.watch(resource_b, &path("b"), ClassSet::CONTENT);
    assert!(matches!(rebound, WatchOutcome::Placed(_)), "a rebind at the share: {rebound:?}");

    assert_eq!(watcher.count(), held(3), "a rebind holds one descriptor once it stands");

    watcher.unwatch(resource_c);
    assert_eq!(watcher.count(), held(2));
    let placed = watcher.watch(resource_d, &path("e"), ClassSet::CONTENT);
    assert!(matches!(placed, WatchOutcome::Placed(_)), "room after an unwatch: {placed:?}");
}
