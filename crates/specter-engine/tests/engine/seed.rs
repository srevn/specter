//! A cold Seed pins its baseline on its first read, even on a structure-only mask.

use specter_core::{Baseline, ClassSet, SubAttachAnchor, SubAttachRequest, WatchState};
use specter_engine::testkit::{Harness, anchor_request};
use std::path::PathBuf;

/// The cold-Seed bypass — the cold-attach latency win preserved on the worst-case mask. A
/// `STRUCTURE`-only watch leaves `content` unannounced, so every closing read of a burst on it reads
/// the whole subtree and a change no event announced reopens its window. But a first read, over a
/// baseline never set, is the baseline: its answer, which shows every entry for the first time, is
/// not sorted, and the burst concludes on it.
#[test]
fn cold_seed_on_structure_only_pins_on_one_read() {
    let mut harness = Harness::new(["/src/a"]);
    let anchor = SubAttachAnchor::Path(PathBuf::from("/src"));
    harness.attach(SubAttachRequest {
        events: ClassSet::STRUCTURE,
        ..anchor_request("build", anchor)
    });
    assert_eq!(
        harness.watch("build").unwatched().unannounced,
        ClassSet::CONTENT,
        "a structure-only watch leaves content unannounced, so its closing reads read it all",
    );

    harness.read("build");

    let build = harness.watch("build");
    assert_eq!(build.state(harness.now()), WatchState::Idle { left_unread: None }, "one read");
    assert!(matches!(build.baseline(), Baseline::Snapshot(_)), "the first read is the baseline");
}
