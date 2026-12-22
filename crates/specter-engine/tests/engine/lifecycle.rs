//! A watch's attach and its reads, over a stated disk: what the Seed's first read watches and says,
//! what a read's answer commits before it is judged and names where it could not read, and the run
//! a burst's deadline forces.

use super::{chains, path, request, undischarged, unreadable};
use specter_core::{
    ClassSet, Departure, Diagnostic, EffectCompletion, EffectOutcome, ForcedWindow, FsEvent,
    LossyPath, ProbeFailure, ProbeOutcome, ProofAuthority, StateAccount, StateLabel, WindowTrigger,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE, anchor_request};
use specter_engine::{Baseline, Input, TreeSnapshot};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// A file anchor's Seed whose read finds nothing there says the read vanished, and leaves the watch
/// with no baseline, having read none.
#[test]
fn vanished_during_seed_diagnoses() {
    let mut harness = Harness::new(["/log.txt"]);
    harness.attach(anchor_request("fmt", "/log.txt"));
    assert_eq!(harness.watch("fmt").label(), StateLabel::Verifying, "a Seed reads at its birth");

    harness.disk_mut().remove("/log.txt");
    let vanished = harness.read("fmt");

    assert!(
        vanished.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeVanished { .. })),
        "{:?}",
        vanished.diagnostics,
    );
    assert_eq!(harness.watch("fmt").baseline(), &Baseline::Unset);
}

/// A file anchor's Seed whose read cannot read it says why.
#[test]
fn failed_during_seed_diagnoses() {
    let mut harness = Harness::new(["/log.txt"]);
    harness.attach(anchor_request("fmt", "/log.txt"));
    let denied = ProbeFailure::Denied { errno: 13 };

    let failed = harness.answer("fmt", ProbeOutcome::Failed(denied));

    let line = Diagnostic::ProbeFailed { watch: harness.watch("fmt").reference(), failure: denied };
    assert!(failed.diagnostics.contains(&line), "{:?}", failed.diagnostics);
}

/// A Seed's first read watches what it lists from its answer: under a mask that hears nothing, each
/// directory, and no file.
#[test]
fn seed_burst_descendants_watched_via_first_probe() {
    let mut harness = Harness::new(["/src/foo.rs", "/src/bar/"]);
    harness.attach(anchor_request("build", "/src"));
    let asked = harness.watcher().asks().len();

    harness.read("build");

    assert_eq!(harness.watcher().asks()[asked..], ["/src/bar"], "the directory's watch alone");
}

/// A read's answer is committed before it is judged: one that concludes nothing, showing an entry
/// for the first time, is the view all the same, and the directory it shows is watched from it. One
/// that could not read what it was sent for changes nothing: no watch asked, the view as it was.
#[test]
fn an_answer_that_does_not_conclude_is_the_view_and_an_unread_one_is_not() {
    let mut harness = Harness::new(["/w/"]);
    harness.attach(request("w", "/w", ClassSet::STRUCTURE));
    harness.read("w");
    let listed = |harness: &Harness| -> Vec<String> {
        let Some(TreeSnapshot::Dir(view)) = harness.watch("w").view() else { panic!("a listing") };
        view.entries().keys().map(ToString::to_string).collect()
    };
    harness.disk_mut().create("/w/d/");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("w");
    let asked = harness.watcher().asks().len();

    let read = harness.read("w");

    assert!(read.effects().is_empty(), "d, shown for the first time, concludes nothing");
    assert_eq!(listed(&harness), ["d"], "the answer is the view");
    assert_eq!(harness.watcher().asks()[asked..], ["/w/d"], "and d is watched from it");

    harness.disk_mut().create("/w/late/");
    harness.disk_mut().create("/w/sealed/");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("w");
    let asked = harness.watcher().asks().len();
    harness.answer("w", undischarged(&harness, harness.request("w"), ["/w/sealed"]));

    assert_eq!(harness.watcher().asks().len(), asked, "an unread answer asks for no watch");
    assert_eq!(listed(&harness), ["d"], "and is not the view");
}

/// A directory swapped for another that its file was carried into: the commit asks for the watch of
/// the directory that took the name, and for no other, for the file under its name is the one the
/// view held, and its watch stands.
#[test]
fn a_file_carried_across_a_directory_swap_keeps_its_watch() {
    let mut harness = Harness::new(["/w/d/f"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().create("/w/n/");
    harness.disk_mut().rename("/w/d/f", "/w/n/f");
    harness.disk_mut().remove("/w/d");
    harness.disk_mut().rename("/w/n", "/w/d");
    harness.inject("/w/d", FsEvent::Gone(Departure::Removed));
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    let asked = harness.watcher().asks().len();

    let fired = harness.conclude("w");

    assert_eq!(harness.watcher().asks()[asked..], ["/w/d"]);
    assert_eq!(harness.watcher().watched("/w/d/f"), Some(DEFAULT_EVENTS));
    assert_eq!(fired.effects().len(), 1, "another directory runs: {:?}", fired.diagnostics);
}

/// A read that could not read a directory names it at the first answer that meets it, and again only
/// for one that joins it, until a read of all it was sent for clears the set: a change heard inside
/// that read keeps the burst from concluding on it, and the directory is named again.
#[test]
fn an_unread_directory_is_named_once_until_a_full_read() {
    let mut harness = Harness::new(["/w/"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");

    harness.disk_mut().create("/w/a/");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("w");
    let first = harness.answer("w", undischarged(&harness, harness.request("w"), ["/w/a"]));
    assert_eq!(unreadable(&first), [path("/w/a")], "named at the first answer that meets it");
    harness.advance_to_read("w");
    let again = harness.answer("w", undischarged(&harness, harness.request("w"), ["/w/a"]));
    assert!(unreadable(&again).is_empty(), "and not at the next");
    harness.disk_mut().create("/w/b/");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("w");
    let joined =
        harness.answer("w", undischarged(&harness, harness.request("w"), ["/w/a", "/w/b"]));
    assert_eq!(unreadable(&joined), [path("/w/b")], "the one that joins it alone");

    harness.advance_to_read("w");
    harness.disk_mut().create("/w/c");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    let full = harness.read("w");
    assert!(full.effects().is_empty(), "the change heard inside the read keeps its window open");

    // `a`, listed by the full read, cannot be read again: the walker stands that listing in for it
    // and names it.
    harness.advance_to_read("w");
    let ProbeOutcome::SubtreeProven { snapshot, .. } = harness.disk().probe(harness.request("w"))
    else {
        panic!("a listing")
    };
    let denied = BTreeSet::from([Arc::from(Path::new("/w/a"))]);
    let authority = ProofAuthority::certify(denied);
    let stood_in = harness.answer("w", ProbeOutcome::SubtreeProven { snapshot, authority });
    assert_eq!(unreadable(&stood_in), [path("/w/a")], "named again after a full read");
}

/// A burst its changes keep from settling past its deadline reads at the deadline, and the read,
/// meeting its window still open, concludes it forced: its Effect says so.
#[test]
fn force_fire_emits_effect_with_forced_true() {
    let mut harness = Harness::new(["/src/a"]);
    let mut watch = request("build", "/src", DEFAULT_EVENTS);
    watch.parameters.settle.max_settle = SETTLE * 2;
    harness.attach(watch);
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
    let cut_short = fired.diagnostics.iter().find_map(|line| match line {
        Diagnostic::WatchFired { forced, .. } => Some(forced),
        _ => None,
    });
    let window =
        ForcedWindow { by: WindowTrigger::Event, path: Some(LossyPath::from(Path::new("/src/a"))) };
    assert_eq!(
        cut_short,
        Some(&Some(window)),
        "and its line what the deadline cut short, and where"
    );
}

/// A burst its deadline cuts short while a surprise holds its window open — an entry a read showed
/// that no event had said — names that entry on its run's line, and leaves the listing that showed
/// it owed to the read after the run, though the run absorbed nothing: nothing will announce the
/// next motion there.
#[test]
fn a_run_forced_on_a_surprise_names_its_entry_and_leaves_it_owed() {
    let mut harness = Harness::new(["/src/"]);
    // A bound inside the window: the deadline falls before the closing read is due.
    let mut watch = request("build", "/src", DEFAULT_EVENTS);
    watch.parameters.settle.max_settle = SETTLE / 2;
    harness.attach(watch);
    harness.read("build");
    harness.disk_mut().create("/src/draft");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.read("build");
    // `late` is made, and no event says it: the deadline takes the closing read at once.
    harness.disk_mut().create("/src/late");
    harness.advance_to_read("build");

    let fired = harness.read("build");

    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let cut_short = fired.diagnostics.iter().find_map(|line| match line {
        Diagnostic::WatchFired { forced, .. } => Some(forced),
        _ => None,
    });
    let window = ForcedWindow {
        by: WindowTrigger::Surprise,
        path: Some(LossyPath::from(Path::new("/src/late"))),
    };
    assert_eq!(cut_short, Some(&Some(window)), "the entry the surprise showed");
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(chains(&harness, "build"), [Path::new("/src")], "the read after the run");
}

/// Of the entries a look's answer claims, in the step its reached deadline sends the closing read,
/// that read takes the one claimed again, whose object left its name and came back: its watch is
/// unbound until its ask is answered. One claimed anew is left out of it.
#[test]
fn an_entry_claimed_again_in_the_step_that_sends_the_closing_read_is_in_it() {
    let mut harness = Harness::new(["/w/a", "/w/b"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().rename("/w/a", "/w/away");
    harness.disk_mut().rename("/w/away", "/w/a");
    harness.disk_mut().create("/w/c");
    harness.inject("/w/a", FsEvent::Gone(Departure::Renamed));
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    let deadline = match harness.watch("w").state(harness.now()) {
        StateAccount::Verifying { burst, .. } => Duration::from_millis(burst.deadline_in_ms),
        other => panic!("expected w reading its look, got {other:?}"),
    };
    harness.advance(deadline);
    assert_eq!(chains(&harness, "w"), [Path::new("/w")], "the look, out at the deadline");
    let asked = harness.watcher().asks().len();

    harness.read("w");

    assert_eq!(harness.watcher().asks()[asked..], ["/w/a", "/w/c"], "each claim asks");
    assert_eq!(chains(&harness, "w"), [Path::new("/w"), Path::new("/w/a")], "the closing read");
}
