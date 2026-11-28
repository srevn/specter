//! A: the open-file limit.

use super::{Daemon, Sandbox, Watch};
use crate::per_watcher;
use specter_bin::testkit::world::Op;
use std::thread;
use std::time::Duration;

/// `w` holding 400 files, watched; the daemon started under an open-file limit of `limit`, soft and
/// hard. On kqueue every watched file holds a descriptor.
fn four_hundred_files(limit: u32) -> Daemon {
    (0..400)
        .fold(Sandbox::new().with(&Op::mkdir("w")), |s, i| {
            s.with(&Op::write(format!("w/f{i:03}"), 1))
        })
        .watch(Watch::at("w"))
        .limit(limit)
        .start()
}

/// An early file and a late one appended, a second apart.
fn append_early_and_late(d: &Daemon) {
    d.make(&Op::append("w/f010", 1));
    thread::sleep(Duration::from_secs(1));
    d.make(&Op::append("w/f390", 1));
    thread::sleep(Duration::from_secs(1));
}

/// More entries than the open-file limit. On kqueue the Seed's binds take every descriptor the daemon
/// has left, so no walk opens a directory, and an append to a watched file runs nothing; the daemon
/// lives. No client connects, and so the Seed is waited out: on kqueue the first client after its
/// binds stops the daemon (E18). inotify's watches take no descriptor, and both appends run.
#[test]
fn a17_more_entries_than_the_open_file_limit() {
    let mut d = four_hundred_files(256);
    thread::sleep(Duration::from_secs(2));
    append_early_and_late(&d);
    assert_eq!(d.exited(), None, "the daemon lives");
    assert_eq!(d.runs("w").len(), per_watcher(0, 2), "the runs: {:?}", d.runs("w"));
    assert!(d.terminate().success(), "the daemon stops cleanly");
}

/// A17's control: the same tree under an ample limit runs each append.
#[test]
fn a17_more_entries_than_the_open_file_limit_under_an_ample_limit() {
    let mut d = four_hundred_files(4096);
    d.settles();
    append_early_and_late(&d);
    d.settles();
    assert_eq!(d.runs("w").len(), 2, "the runs: {:?}", d.runs("w"));
    assert!(d.terminate().success(), "the daemon stops cleanly");
}
