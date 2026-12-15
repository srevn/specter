//! The open-file limit.

use super::{Sandbox, Watch};
use specter_bin::testkit::per_watcher;
use specter_bin::testkit::world::Op;
use std::fs;
use std::thread;
use std::time::Duration;

/// `w` holding 400 files, before the daemon starts. On kqueue every watched file holds a descriptor.
fn four_hundred_files() -> Sandbox {
    (0..400).fold(Sandbox::new().with(&Op::mkdir("w")), |sandbox, index| {
        sandbox.with(&Op::write(format!("w/f{index:03}"), 1))
    })
}

/// An early file and a late one appended, a second apart.
fn append_early_and_late(daemon: &super::Daemon) {
    daemon.make(&Op::append("w/f010", 1));
    thread::sleep(Duration::from_secs(1));
    daemon.make(&Op::append("w/f390", 1));
    thread::sleep(Duration::from_secs(1));
}

/// More entries than the open-file limit. On kqueue the watcher keeps to its share of the limit and
/// refuses the rest of the Seed's binds unopened, in the order of their names: an append to an early
/// file runs, one to a late file runs nothing. inotify's watches take no descriptor, and both appends
/// run.
#[test]
fn more_entries_than_the_open_file_limit() {
    let mut daemon = four_hundred_files().watch(Watch::at("w")).limit(256).start();
    daemon.settles();
    append_early_and_late(&daemon);
    daemon.settles();
    assert_eq!(daemon.runs("w").len(), per_watcher(1, 2), "the runs: {:?}", daemon.runs("w"));
    assert!(daemon.terminate().success(), "the daemon stops cleanly");
}

/// `more_entries_than_the_open_file_limit`'s control: the same tree under an ample limit runs each
/// append.
#[test]
fn more_entries_than_the_open_file_limit_under_an_ample_limit() {
    let mut daemon = four_hundred_files().watch(Watch::at("w")).limit(4096).start();
    daemon.settles();
    append_early_and_late(&daemon);
    daemon.settles();
    assert_eq!(daemon.runs("w").len(), 2, "the runs: {:?}", daemon.runs("w"));
    assert!(daemon.terminate().success(), "the daemon stops cleanly");
}

/// Under a soft limit alone: the daemon raises it to the hard one, every file is watched and each
/// append runs, and the command starts under the limit the daemon was started with.
#[test]
fn more_entries_than_the_open_file_limit_under_a_soft_limit_alone() {
    let watch = Watch::at("w").then(r#"ulimit -n >> "$RUNS.limit""#);
    let mut daemon = four_hundred_files().watch(watch).soft_limit(256).start();
    daemon.settles();
    append_early_and_late(&daemon);
    daemon.settles();
    assert_eq!(daemon.runs("w").len(), 2, "the runs: {:?}", daemon.runs("w"));
    let limits = fs::read_to_string(daemon.kept("w", "limit")).expect("each run says its limit");
    assert_eq!(limits, "256\n256\n", "the command's limit");
    assert!(daemon.terminate().success(), "the daemon stops cleanly");
}

/// Under a limit of 64, the Seed's binds of 120 files would take every descriptor the daemon has on
/// kqueue: the watcher keeps to its share, and a client is answered across the binds and after them.
/// inotify's watches take none.
#[test]
fn descriptors_exhausted_then_a_client() {
    let mut daemon = (0..120)
        .fold(Sandbox::new().with(&Op::mkdir("w")), |sandbox, index| {
            sandbox.with(&Op::write(format!("w/f{index:03}"), 0))
        })
        .watch(Watch::at("w"))
        .limit(64)
        .start();
    assert_eq!(daemon.idles_or_exits(), "idle");
}
