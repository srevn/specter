//! A cold Seed's first read is the baseline: the Seed concludes on it, even on a structure-only mask,
//! and what changes after it runs, though something holds the Seed's burst open.

use super::request;
use specter_core::{ClassSet, FsEvent, StateAccount, StateLabel};
use specter_engine::Baseline;
use specter_engine::testkit::{DEFAULT_EVENTS, Harness};

/// The cold-Seed bypass — the cold-attach latency win preserved on the worst-case mask. A
/// `STRUCTURE`-only watch leaves `content` unannounced, so every closing read of a burst on it reads
/// the whole subtree and a change no event announced reopens its window. But a first read, over a
/// baseline never set, is the baseline: its answer, which shows every entry for the first time, is
/// not sorted, and the burst concludes on it.
#[test]
fn cold_seed_on_structure_only_pins_on_one_read() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("build", "/src", ClassSet::STRUCTURE));
    assert_eq!(
        harness.watch("build").unwatched().unannounced,
        ClassSet::CONTENT,
        "a structure-only watch leaves content unannounced, so its closing reads read it all",
    );

    harness.read("build");

    let build = harness.watch("build");
    assert_eq!(build.state(harness.now()), StateAccount::Idle { left_unread: None }, "one read");
    assert!(matches!(build.baseline(), Baseline::Snapshot(_)), "the first read is the baseline");
}

/// What a watch attached over is its tree as its first read shows it, not as its Seed's burst leaves
/// it: a write after that read is run on, though an event while it was out holds the burst open.
#[test]
fn a_write_after_the_first_read_runs_though_its_seed_has_not_concluded() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("build", "/src", DEFAULT_EVENTS));
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("build");
    assert_eq!(harness.watch("build").label(), StateLabel::Batching, "premise: its burst goes on");

    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));

    assert_eq!(harness.conclude("build").effects.len(), 1, "the write is run on");
}
