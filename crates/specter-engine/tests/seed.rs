//! A cold Seed pins its baseline on its first read, even on a structure-only mask.

use specter_core::testkit::dir_snap;
use specter_core::{Baseline, ClassSet};
use specter_engine::Engine;
use specter_engine::testkit::{anchor_dir, attach_structure_only, seed_to_idle};
use std::time::{Duration, Instant};

const SETTLE: Duration = Duration::from_millis(100);

/// The cold-Seed bypass — the cold-attach latency win preserved on the worst-case mask. A
/// `STRUCTURE`-only Profile leaves `content` unannounced, so every closing read of a burst on it
/// reads the whole subtree and a change no event announced reopens its window. But a first read,
/// over a baseline never set, is the baseline: its answer, which shows every entry for the first
/// time, is not sorted. The single Authoritative response folds to `Stable(Natural)` and the burst
/// finishes in one read.
///
/// Pins the regression guard for the cold-attach latency win: a structure-only Profile must not
/// reopen a cold Seed's window on what its first read shows (no extra settle window).
/// [`seed_to_idle`] asserts internally that one Authoritative read pins to Idle.
#[test]
fn cold_seed_on_structure_only_pins_on_one_read() {
    let mut e = Engine::new();
    let r = anchor_dir(&mut e, "src");
    let now = Instant::now();
    let (_sid, pid) = attach_structure_only(&mut e, r, now);
    assert_eq!(
        e.profiles().get(pid).unwrap().unannounced(),
        ClassSet::CONTENT,
        "fixture sanity: a structure-only Profile leaves content unannounced \
         (so a burst's closing reads read the whole subtree)",
    );

    let snap = dir_snap(&[]);
    let done = seed_to_idle(&mut e, pid, &snap, now);
    assert_eq!(done, now + SETTLE, "cold-Seed bypass: one Authoritative read (no retry loop)");
    assert!(
        matches!(e.profiles().get(pid).unwrap().baseline(), Baseline::Snapshot(_)),
        "cold-Seed bypass establishes the baseline on the first read",
    );
}
