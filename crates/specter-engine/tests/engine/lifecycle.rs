//! A watch's Seed and its burst's bound, over a stated disk: what the Seed's first read watches and
//! says, and the run a burst's deadline forces.

use specter_core::{ClassSet, Diagnostic, FsEvent, StateLabel, SubAttachAnchor, SubAttachRequest};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE, anchor_request};
use std::path::PathBuf;

/// The fixtures' watch `name` on `anchor`.
fn request(name: &str, anchor: &str) -> SubAttachRequest {
    anchor_request(name, SubAttachAnchor::Path(PathBuf::from(anchor)))
}

/// A file anchor's Seed whose read finds nothing there says the read vanished.
#[test]
fn vanished_during_seed_diagnoses() {
    let mut harness = Harness::new(["/log.txt"]);
    harness.attach(request("fmt", "/log.txt"));
    assert_eq!(harness.watch("fmt").label(), StateLabel::Verifying, "a Seed reads at its birth");

    harness.disk_mut().remove("/log.txt");
    let vanished = harness.read("fmt");

    assert!(
        vanished.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeVanished { .. })),
        "{:?}",
        vanished.diagnostics,
    );
}

/// A Seed's first read watches what it lists from its answer: under a mask that hears nothing, each
/// directory, and no file.
#[test]
fn seed_burst_descendants_watched_via_first_probe() {
    let mut harness = Harness::new(["/src/foo.rs", "/src/bar/"]);
    harness.attach(request("build", "/src"));
    let asked = harness.watcher().asks().len();

    harness.read("build");

    assert_eq!(harness.watcher().asks()[asked..], ["/src/bar"], "the directory's watch alone");
}

/// A burst its changes keep from settling past its deadline reads at the deadline, and the read,
/// meeting its window still open, concludes it forced: its Effect says so.
#[test]
fn force_fire_emits_effect_with_forced_true() {
    let mut harness = Harness::new(["/src/a"]);
    let max_settle = SETTLE * 2;
    harness.attach(SubAttachRequest {
        events: DEFAULT_EVENTS,
        max_settle,
        ..request("build", "/src")
    });
    harness.read("build");

    // A write each half settle, the last a half settle before the deadline.
    for size in 1..=4 {
        harness.disk_mut().write("/src/a", size);
        harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
        harness.advance(SETTLE / 2);
    }
    assert!(harness.watch("build").is_probing(), "the deadline sent the read");
    let fired = harness.read("build");

    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    assert!(effect.forced, "a forced run's Effect says so");
}
