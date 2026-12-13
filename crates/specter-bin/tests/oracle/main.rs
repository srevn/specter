//! The oracle: scenarios of the stepped world (`specter_bin::testkit::world`), or, where one turns
//! on the kernel's limits or on a command that runs, of the built daemon itself ([`daemon`]), each
//! pinned to the daemon's whole answer, so that a change of behaviour moves a pin before it lands.
//! A module is a subject, named alike in both tiers: a scenario goes to the module of what it turns
//! on — the anchor, a FIFO, a glob, a watch's first read (`seed`), a note the watcher lost
//! (`overflow`), the open-file limit, what a quiet window may be read as (`quiet`) — and otherwise
//! to the phase its change lands in: before the fire (`settle`), while the command runs (`run`), or
//! after its exit (`exit`).
//!
//! Every world here holds its watched tree at `w`, under a watch named `w`, `settle` 1 s and
//! `max_settle` 8 s unless the scenario says otherwise. Its cold Seed reads `w` at 3 and pins at 4.

mod anchor;
mod daemon;
mod exit;
mod fifo;
mod glob;
mod overflow;
mod quiet;
mod run;
mod seed;
mod settle;

use specter_bin::testkit::world::{Command, Op, Scenario, Watch};
use specter_core::ClassSet;

/// The default mask of a subtree watch: `structure` and `content`.
const DEFAULT: ClassSet = ClassSet::DEFAULT_SUBTREE_ROOT;
const STRUCTURE: ClassSet = ClassSet::STRUCTURE;

/// A world holding `w`, watched under `events`.
fn watch(events: ClassSet) -> Scenario {
    on(Watch::at("w").events(events))
}

/// A world holding `w`, watched by `watch`.
fn on(watch: Watch) -> Scenario {
    Scenario::new().with(Op::mkdir("w")).watch(watch)
}

/// `prime.txt` made at 1000: the watch runs once, and has fired, before the scenario begins.
fn primed(scenario: Scenario) -> Scenario {
    scenario.at(1000, Op::write("w/prime.txt", 1))
}

/// A pin where the platform's watcher decides it: kqueue's, or inotify's.
fn per_watcher<T>(kqueue: T, inotify: T) -> T {
    if cfg!(target_os = "linux") { inotify } else { kqueue }
}

/// A pin where the volume decides it: one whose kernel raises a note for a write through a shared
/// mapping, or FreeBSD's ZFS or tmpfs, which move the file's stamps and raise nothing.
fn per_volume<T>(heard: T, unheard: T) -> T {
    // The world's root is made in the temp dir.
    #[cfg(target_os = "freebsd")]
    let silent = matches!(
        specter_sensor::testkit::kernel::file_system(&std::env::temp_dir())
            .expect("the temp dir's volume answers statfs")
            .as_str(),
        "zfs" | "tmpfs"
    );
    #[cfg(not(target_os = "freebsd"))]
    let silent = false;
    if silent { unheard } else { heard }
}

/// What replaces the directory `dir` with a new one holding `files`, one byte each: the new one made
/// beside it, the old one removed, the new one moved to its name. The new object holds an inode
/// number before the old one's is freed, so no file system can hand that number back to the name,
/// as ext4 would to a `mkdir` after `rm -rf`.
fn replacing(dir: &str, files: &[&str]) -> Vec<Op> {
    let new = format!("{dir}.new");
    std::iter::once(Op::mkdir(new.as_str()))
        .chain(files.iter().map(|file| Op::write(format!("{new}/{file}"), 1)))
        .chain([Op::remove_all(dir), Op::rename(new.as_str(), dir)])
        .collect()
}

/// `w/<prefix>01`, `02`, … `count`, one byte each, the first at `from` and one every `step` ms.
fn creates(scenario: Scenario, prefix: &str, from: u64, step: u64, count: usize) -> Scenario {
    scenario.each(from, step, (1..=count).map(|i| Op::write(format!("w/{prefix}{i:02}"), 1)))
}

/// `trig` made at 1000 in `scenario`'s `w`: one run, whose command lasts two seconds.
fn running_for_two_seconds(scenario: Scenario) -> Scenario {
    scenario.at(1000, Op::write("w/trig", 1)).command(1, Command::lasting(2000))
}

/// `trig` at 1000 under `watch`, `settle` 500 ms and `max_settle` 2 s, the least `max_settle` a
/// config takes over that `settle`: the command never ends, and is stopped at its deadline, four
/// `max_settle` after it starts.
fn hung(watch: Watch) -> Scenario {
    on(watch.settle(500).max_settle(2000))
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .command(1, Command::default().hung())
        .until(17_000)
}

/// A per-file Sub alone, structure-only, over `a.txt`.
fn per_file() -> Scenario {
    on(Watch::at("w").per_file().events(STRUCTURE)).with(Op::write("w/a.txt", 1))
}
