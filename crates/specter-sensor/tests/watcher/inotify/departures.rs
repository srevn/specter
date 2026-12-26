//! What an inotify record says of a watched file where the look it is judged by cannot be taken, or
//! comes before the name has gone. What takes a file from its name, on every kernel, is
//! `departures`'.

use crate::departures::watched;
use crate::{PATIENCE, drain_for, poll_for};
use libc::c_long;
use mio::Events;
use nix::sched::{CpuSet, sched_getcpu, sched_setaffinity};
use nix::sys::resource::{UsageWho, getrusage};
use nix::unistd::Pid;
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, LookOutcome, WatchOutcome};
use specter_sensor::testkit::ModeGuard;
use specter_sensor::{FsWatcher, InotifyWatcher, Watcher};
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

/// A look that fails keeps each record's word: the file's directory made unreadable after a chmod,
/// its attribute record is an attribute change, judged as though everything moved; after another
/// name's move, its move-self is its departure.
#[test]
fn a_record_whose_look_fails_keeps_its_word() {
    let temp_dir = tempfile::tempdir().unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let both = ClassSet::CONTENT | ClassSet::METADATA;
    let [chmodded, moved] = [temp_dir.path().join("chmodded"), temp_dir.path().join("moved")];
    let chmodded_resource = watched(&mut watcher, 1, &chmodded, &["f"], both);
    let moved_resource = watched(&mut watcher, 2, &moved, &["f", "g"], both);
    let _ = drain_for(&mut watcher, Duration::from_millis(100));

    fs::set_permissions(chmodded.join("f"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(moved.join("g"), moved.join("h")).unwrap();
    let _closed = [&chmodded, &moved].map(|dir| ModeGuard::set(dir, 0o000));
    let mut drawn = drain_for(&mut watcher, Duration::from_millis(300));
    drawn.sort_by_key(|&(resource, _)| resource != chmodded_resource);
    assert_eq!(
        drawn,
        [
            (chmodded_resource, FsEvent::Changed(both)),
            (moved_resource, FsEvent::Gone(Departure::Renamed))
        ]
    );
}

/// What keeps a watched file once its name goes.
#[derive(Clone, Copy, Debug)]
enum Keeper {
    /// A reader that holds it open.
    Reader,
    /// Another name, there when the watch was placed.
    Name,
    /// Another name, made since the watcher last looked: its links are as many as it saw once the
    /// watched one goes.
    NameSince,
}

/// A file unlinked on the one processor its watcher sleeps on is told removed as its record wakes
/// the watcher, whatever keeps the file, and its name is found to hold nothing by the look the engine
/// takes on that word. The kernel raises the record before the name goes; one that preempts runs
/// the thread it wakes at once, which finds the file there still. One that does not preempt passes
/// this for want of its subject.
#[test]
fn an_unlink_that_wakes_its_watcher_is_told_once_the_name_has_gone() {
    let mut processor = CpuSet::new();
    processor.set(sched_getcpu().unwrap()).unwrap();
    sched_setaffinity(Pid::from_raw(0), &processor).unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let file: Arc<Path> = Arc::from(temp_dir.path().join("file"));
    let other = temp_dir.path().join("other");
    // A file of another directory. Its look asks for a wait there, which says nothing of `file`'s.
    let elsewhere = temp_dir.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let [apart, link] = ["apart", "link"].map(|name| elsewhere.join(name));
    fs::write(&apart, "x").unwrap();
    let mut watcher = InotifyWatcher::new().unwrap();
    let placed = watcher.watch(key(2), &Arc::from(apart.as_path()), ClassSet::EMPTY);
    assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");
    let (mut poll, mut ready) = (poll_for(&watcher), Events::with_capacity(1));
    let rounds = (0..100).flat_map(|round| {
        [Keeper::Reader, Keeper::Name, Keeper::NameSince].map(|keeper| (round, keeper))
    });
    for (round, keeper) in rounds {
        let _ = fs::remove_file(&other);
        fs::write(&file, "x").unwrap();
        let _reader = matches!(keeper, Keeper::Reader).then(|| File::open(&file).unwrap());
        if matches!(keeper, Keeper::Name) {
            fs::hard_link(&file, &other).unwrap();
        }
        let placed = watcher.watch(key(1), &file, ClassSet::CONTENT);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "round {round}, {keeper:?}: {placed:?}");
        if matches!(keeper, Keeper::NameSince) {
            fs::hard_link(&file, &other).unwrap();
        }
        // Between the new name's record and the unlink's, which the kernel would merge, and wake
        // nobody.
        fs::hard_link(&apart, &link).unwrap();
        fs::remove_file(&link).unwrap();
        // The edge of each record queued by now, so that the unlink's is the next to end a poll.
        poll.poll(&mut ready, Some(Duration::ZERO)).unwrap();

        let remover = thread::spawn({
            let file = Arc::clone(&file);
            move || {
                // The watcher sleeps by then.
                thread::sleep(Duration::from_micros(300));
                fs::remove_file(file).unwrap();
            }
        });
        poll.poll(&mut ready, Some(PATIENCE)).unwrap();
        assert!(!ready.is_empty(), "round {round}, {keeper:?}");
        let told = drain_for(&mut watcher, Duration::ZERO);
        let found = watcher.look(&file);
        remover.join().unwrap();

        assert_eq!(
            told,
            [(key(1), FsEvent::Gone(Departure::Removed))],
            "round {round}, {keeper:?}"
        );
        assert_eq!(found, LookOutcome::Vanished, "round {round}, {keeper:?}");
        assert_eq!(watcher.count().held, 1, "round {round}, {keeper:?}");
    }
}

/// A drain waits in a directory once, however many of its files may have lost a link, and for no
/// change that something else explains: here a mode's. Programs that rename entries there hold the
/// lock it waits for nearly all the time, and the kernel counts each wait of a thread as a switch
/// of its own accord.
#[test]
fn a_drain_waits_once_in_a_directory_and_only_where_a_link_may_have_gone() {
    const FILES: u64 = 100;
    const DRAINS: c_long = 100;
    const HANDS: usize = 8;
    let temp_dir = tempfile::tempdir().unwrap();
    let [here, link] = ["here", "link"].map(|name| temp_dir.path().join(name));
    fs::create_dir(&here).unwrap();
    let files: Vec<Arc<Path>> =
        (0..FILES).map(|index| Arc::from(here.join(format!("f{index}")))).collect();
    let mut watcher = InotifyWatcher::new().unwrap();
    for (slot, file) in (1..).zip(&files) {
        fs::write(file, "x").unwrap();
        let placed = watcher.watch(key(slot), file, ClassSet::CONTENT);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");
    }

    let switches = || getrusage(UsageWho::RUSAGE_THREAD).unwrap().voluntary_context_switches();
    // How often the drains waited, one after each round of `change` over the files.
    let mut waits = |change: &dyn Fn(&Path, c_long)| -> c_long {
        let rounds = (0..DRAINS).map(|round| {
            for file in &files {
                change(file, round);
            }
            let before = switches();
            watcher.drain_ready(&mut Vec::new()).unwrap();
            switches() - before
        });
        rounds.sum()
    };
    let (here, stop) = (&here, &AtomicBool::new(false));
    let (links, modes) = thread::scope(|scope| {
        for hand in 0..HANDS {
            scope.spawn(move || {
                let names = ["a", "b"].map(|name| here.join(format!("{name}{hand}")));
                fs::write(&names[0], "x").unwrap();
                while !stop.load(Ordering::Relaxed) {
                    fs::rename(&names[0], &names[1]).unwrap();
                    fs::rename(&names[1], &names[0]).unwrap();
                }
            });
        }
        let links = waits(&|file, _| {
            fs::hard_link(file, &link).unwrap();
            fs::remove_file(&link).unwrap();
        });
        let modes = waits(&|file, round| {
            let mode = if round % 2 == 0 { 0o600 } else { 0o640 };
            fs::set_permissions(file, fs::Permissions::from_mode(mode)).unwrap();
        });
        stop.store(true, Ordering::Relaxed);
        (links, modes)
    });
    assert!((DRAINS / 10..=2 * DRAINS).contains(&links), "{links} waits in {DRAINS} drains");
    assert!(modes < DRAINS / 10, "{modes} waits in {DRAINS} drains, for a mode");
}
