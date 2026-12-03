//! A kqueue watch holds a descriptor, and the watcher answers `Failed(Pressure)` for want of one:
//! past its share, before it opens anything, and past the process's open-file limit, where the kernel
//! refuses the open with `EMFILE` or `ENFILE`.
//!
//! The lowered rlimit is the process's; nextest runs each test in a process of its own. macOS /
//! FreeBSD only.

#![cfg(any(target_os = "macos", target_os = "freebsd"))]

use nix::sys::resource::{Resource, setrlimit};
use slotmap::SlotMap;
use specter_core::{ClassSet, ResourceId, WatchOutcome};
use specter_sensor::{FsWatcher, KqueueWatcher, WatchCount, WatchFailure};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

#[test]
fn watch_eventually_returns_emfile_under_low_rlimit() {
    // Pre-create files BEFORE lowering rlimit. `std::fs::write` opens the file, which requires its
    // own fd; doing this first keeps the setup phase from itself hitting EMFILE.
    let tmp = TempDir::new().unwrap();
    let mut paths = Vec::with_capacity(200);
    for i in 0..200 {
        let p: Arc<Path> = Arc::from(tmp.path().join(format!("f{i}")));
        std::fs::write(&p, "").unwrap();
        paths.push(p);
    }

    // Lower the per-process FD ceiling. 64 leaves room for stdio (3) + the test runner's pipes +
    // the `KqueueWatcher`'s own kqueue fd + tempfile's cleanup fds, while still being tight enough
    // that ~50 successful watches exhaust the budget.
    setrlimit(Resource::RLIMIT_NOFILE, 64, 64).expect("setrlimit");

    let mut w = KqueueWatcher::new(usize::MAX).expect("kqueue_new under rlimit");
    let mut sm = SlotMap::<ResourceId, ()>::with_key();

    let mut emfile_seen = false;
    for p in &paths {
        let r = sm.insert(());
        match w.watch(r, p, ClassSet::EMPTY) {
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

    drop(w);
}

/// A watcher keeps to its share: past it a slot that holds no descriptor is refused before anything
/// is opened, while a slot that holds one is kept, or bound again to another object at its name,
/// and a slot let go leaves room. It counts what it holds of the share at each turn.
#[test]
fn a_watcher_keeps_to_its_share() {
    let tmp = TempDir::new().unwrap();
    let path = |name: &str| -> Arc<Path> { Arc::from(tmp.path().join(name)) };
    for name in ["a", "b", "c", "e", "replacement", "locked"] {
        fs::write(path(name), "x").unwrap();
    }
    // Its open fails `EACCES`: only a refusal made before any open answers `Pressure` for it.
    fs::set_permissions(path("locked"), Permissions::from_mode(0o000)).unwrap();
    let mut w = KqueueWatcher::new(3).unwrap();
    let mut slots = SlotMap::<ResourceId, ()>::with_key();
    let [ra, rb, rc, rd] = std::array::from_fn(|_| slots.insert(()));
    for (r, name) in [(ra, "a"), (rb, "b"), (rc, "c")] {
        let placed = w.watch(r, &path(name), ClassSet::CONTENT);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "{name}: {placed:?}");
    }

    let held = |held| WatchCount { held, share: Some(3) };
    assert_eq!(w.count(), held(3));

    let refused = w.watch(rd, &path("locked"), ClassSet::CONTENT);
    let past_its_share = WatchOutcome::Failed(WatchFailure::Pressure { errno: libc::EMFILE });
    assert_eq!(refused, past_its_share, "a new slot at the share is refused unopened");
    assert_eq!(w.count(), held(3), "a refused slot holds nothing");
    let kept = w.watch(ra, &path("a"), ClassSet::CONTENT | ClassSet::METADATA);
    assert!(matches!(kept, WatchOutcome::Kept(_)), "a moved mask at the share: {kept:?}");
    fs::rename(path("replacement"), path("b")).unwrap();
    let rebound = w.watch(rb, &path("b"), ClassSet::CONTENT);
    assert!(matches!(rebound, WatchOutcome::Placed(_)), "a rebind at the share: {rebound:?}");

    assert_eq!(w.count(), held(3), "a rebind holds one descriptor once it stands");

    w.unwatch(rc);
    assert_eq!(w.count(), held(2));
    let placed = w.watch(rd, &path("e"), ClassSet::CONTENT);
    assert!(matches!(placed, WatchOutcome::Placed(_)), "room after an unwatch: {placed:?}");
}
