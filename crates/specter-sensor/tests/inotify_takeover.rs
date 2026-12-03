//! One slot's add reaching another slot's watch: inotify keeps one watch an inode, whatever names
//! it has, so an add through a second link to a watched inode hands back the watch of the slot that
//! holds it — as does an add at a name the watched inode has just been moved to. Linux only.

#![cfg(target_os = "linux")]

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use slotmap::SlotMap;
use specter_core::{ClassSet, Departure, FsEvent, ResourceId, WatchFailure, WatchOutcome};
use specter_sensor::{FsWatcher, InotifyWatcher, WatchCount, WatcherEvent};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Every `Fs` event the watcher emits over the next `dur`.
fn drain_for(w: &mut InotifyWatcher, dur: Duration) -> Vec<(ResourceId, FsEvent)> {
    let deadline = Instant::now() + dur;
    let mut poll = Poll::new().expect("mio Poll");
    let raw = w.as_fd().as_raw_fd();
    poll.registry()
        .register(&mut SourceFd(&raw), Token(0), Interest::READABLE)
        .expect("register inotify fd");
    let mut events = Events::with_capacity(8);
    let mut out = Vec::new();
    // The first drain is made before any poll: a departure owed by a takeover is the watcher's, and
    // no record wakes the poll for it.
    loop {
        let mut drained = Vec::new();
        if w.drain_ready(&mut drained).is_err() {
            break;
        }
        out.extend(drained.into_iter().filter_map(|ev| match ev {
            WatcherEvent::Fs { resource, event } => Some((resource, event)),
            WatcherEvent::Overflow { .. } => None,
        }));
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero()
            || poll.poll(&mut events, Some(left.min(Duration::from_millis(50)))).is_err()
        {
            break;
        }
    }
    out
}

fn path(tmp: &TempDir, name: &str) -> Arc<Path> {
    Arc::from(tmp.path().join(name))
}

/// A watched file renamed onto a name another slot asks for: the add hands back the renamed file's
/// watch, whose name no longer holds it, and the asker takes it over — whether the old slot's release
/// lands after the ask or before it. Writes to the file reach the asker, and the old slot, let go,
/// is told nothing.
#[test]
fn a_watch_whose_inode_left_its_name_for_another_is_taken_over_in_either_order() {
    for release_first in [false, true] {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (path(&tmp, "a"), path(&tmp, "b"));
        std::fs::write(&a, "x").unwrap();
        let mut w = InotifyWatcher::new().unwrap();
        let mut sm = SlotMap::<ResourceId, ()>::with_key();
        let (ra, rb) = (sm.insert(()), sm.insert(()));
        assert!(matches!(w.watch(ra, &a, ClassSet::CONTENT), WatchOutcome::Placed(_)));
        std::fs::rename(&a, &b).unwrap();
        let _ = drain_for(&mut w, Duration::from_millis(100));

        if release_first {
            w.unwatch(ra);
        }
        let asked = w.watch(rb, &b, ClassSet::CONTENT);
        assert!(
            matches!(asked, WatchOutcome::Placed(_)),
            "release first: {release_first}; {asked:?}"
        );
        w.unwatch(ra);

        std::fs::write(&b, "y").unwrap();
        let out = drain_for(&mut w, Duration::from_millis(300));
        assert!(
            out.iter().any(|(r, e)| {
                *r == rb && matches!(e, FsEvent::Changed(c) if c.contains(ClassSet::CONTENT))
            }),
            "release first: {release_first}; {out:?}"
        );
        assert!(out.iter().all(|(r, _)| *r != ra), "release first: {release_first}; {out:?}");
    }
}

/// A takeover from a slot whose departure is still queued, undrained, on the watch it loses: that
/// slot is told it at the next drain. The queued move-self is read on the watch's new slot, whose
/// name holds the inode: another name's move, a link note, which a content watch does not hear.
#[test]
fn a_slot_whose_watch_is_taken_over_is_told_its_departure() {
    let tmp = TempDir::new().unwrap();
    let (a, b) = (path(&tmp, "a"), path(&tmp, "b"));
    std::fs::write(&a, "x").unwrap();
    std::fs::write(&b, "y").unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let (ra, rb) = (sm.insert(()), sm.insert(()));
    assert!(matches!(w.watch(ra, &a, ClassSet::CONTENT), WatchOutcome::Placed(_)));
    assert!(matches!(w.watch(rb, &b, ClassSet::CONTENT), WatchOutcome::Placed(_)));
    let _ = drain_for(&mut w, Duration::from_millis(100));

    std::fs::rename(&a, &b).unwrap();
    let asked = w.watch(rb, &b, ClassSet::CONTENT);
    assert!(matches!(asked, WatchOutcome::Placed(_)), "{asked:?}");

    let out = drain_for(&mut w, Duration::from_millis(300));
    assert_eq!(out, [(ra, FsEvent::Gone(Departure::Renamed))]);
}

/// A takeover where nothing is queued, the inode's name left above its watch by an ancestor's rename,
/// owes the old slot its departure, and says so until a drain hands it over.
#[test]
fn a_takeover_with_nothing_queued_owes_the_old_slot_its_departure() {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir(tmp.path().join("p")).unwrap();
    let (a, b) = (path(&tmp, "p/a"), path(&tmp, "q/a"));
    std::fs::write(&a, "x").unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let (ra, rb) = (sm.insert(()), sm.insert(()));
    assert!(matches!(w.watch(ra, &a, ClassSet::CONTENT), WatchOutcome::Placed(_)));
    std::fs::rename(tmp.path().join("p"), tmp.path().join("q")).unwrap();
    assert!(!w.owes(), "nothing is owed before the takeover");

    let asked = w.watch(rb, &b, ClassSet::CONTENT);
    assert!(matches!(asked, WatchOutcome::Placed(_)), "{asked:?}");
    assert!(w.owes(), "the takeover owes the old slot its departure");
    let mut drained = Vec::new();
    assert_eq!(w.drain_ready(&mut drained).expect("drain"), 0, "no record was queued");
    assert!(
        matches!(
            &drained[..],
            [WatcherEvent::Fs { resource, event: FsEvent::Gone(Departure::Renamed) }] if *resource == ra
        ),
        "{drained:?}"
    );
    assert!(!w.owes(), "the drain handed it over");
}

/// A second link to a watched inode is refused, holding no watch, and the inode's watch keeps the
/// mask of the slot that holds it: the asker's add replaced it, and it is given back.
#[test]
fn a_second_link_is_refused_and_the_watch_keeps_its_mask() {
    let tmp = TempDir::new().unwrap();
    let (a, b) = (path(&tmp, "a"), path(&tmp, "b"));
    std::fs::write(&a, "x").unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    let mut w = InotifyWatcher::new().unwrap();
    let mut sm = SlotMap::<ResourceId, ()>::with_key();
    let (ra, rb) = (sm.insert(()), sm.insert(()));
    let both = ClassSet::CONTENT | ClassSet::METADATA;
    assert!(matches!(w.watch(ra, &a, both), WatchOutcome::Placed(_)));
    let refused = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EEXIST });
    assert_eq!(w.watch(rb, &b, ClassSet::CONTENT), refused);
    assert_eq!(w.count(), WatchCount { held: 1, share: None }, "one watch, and no share kept");

    std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = drain_for(&mut w, Duration::from_millis(300));
    assert!(
        out.iter().any(|(r, e)| {
            *r == ra && matches!(e, FsEvent::Changed(c) if c.contains(ClassSet::METADATA))
        }),
        "{out:?}"
    );
}
