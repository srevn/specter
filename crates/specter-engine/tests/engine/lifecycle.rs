//! A watch's attach and its reads, over a stated disk: what the Seed's first read watches and says,
//! and what a read's answer commits before it is judged and names where it could not read.

use super::{chains, path, request, undischarged, unreadable};
use specter_core::testkit::{dir_snapshot, proven, root_path};
use specter_core::{
    ClassSet, Departure, Diagnostic, FsEvent, ProbeFailure, ProbeOutcome, ProbeRead,
    ProofAuthority, StateAccount, StateLabel, SubtreeWalk,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE, anchor_request};
use specter_engine::{Baseline, TreeSnapshot};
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

/// A read rooted below its anchor carries the view's own listing of its root, on which the walker
/// stands each directory there that nothing asks it to read.
#[test]
fn a_read_below_its_anchor_carries_the_views_listing_of_its_root() {
    let mut harness = Harness::new(["/w/d/f"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().write("/w/d/f", 1);
    harness.inject("/w/d/f", FsEvent::Changed(ClassSet::CONTENT));

    harness.advance_to_read("w");

    let request = harness.request("w");
    assert_eq!(root_path(request), Path::new("/w/d"));
    let ProbeRead::Subtree(SubtreeWalk { prior: Some(prior), .. }) = &request.read else {
        panic!("a walk over a listing: {request:?}")
    };
    assert!(prior.entries().contains_key("f"), "{prior:?}");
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

/// A listing that answers a file anchor's stat is the walker's breach, loud in a debug build: a stat
/// that finds a directory in the file's place answers it gone, as which a release one takes the
/// listing rather than graft it onto a file's view.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
#[should_panic(expected = "walker contract violated")]
fn a_listing_that_answers_a_file_anchors_stat_is_loud_in_debug() {
    let mut harness = Harness::new(["/log.txt"]);
    harness.attach(request("fmt", "/log.txt", ClassSet::METADATA));
    harness.read("fmt");
    // A chmod opens a burst, whose closing read stats the file.
    harness.inject("/log.txt", FsEvent::Changed(ClassSet::METADATA));
    harness.advance_to_read("fmt");
    assert!(matches!(harness.request("fmt").read, ProbeRead::AnchorFile), "fixture: a stat");

    harness.answer("fmt", proven(dir_snapshot(&[])));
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

    assert!(read.effects.is_empty(), "d, shown for the first time, concludes nothing");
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
    assert_eq!(fired.effects.len(), 1, "another directory runs: {:?}", fired.diagnostics);
}

/// A read names each directory it could not read at the first answer that meets it, and those that
/// join it alone at a later one, until a read of all it was sent for clears the set: a change heard
/// inside that read keeps the burst from concluding on it, and a directory is named again.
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
    for made in ["/w/b/", "/w/d/"] {
        harness.disk_mut().create(made);
    }
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("w");
    let dirs = ["/w/a", "/w/b", "/w/d"];
    let joined = harness.answer("w", undischarged(&harness, harness.request("w"), dirs));
    assert_eq!(unreadable(&joined), [path("/w/b"), path("/w/d")], "those that join it alone");

    harness.advance_to_read("w");
    harness.disk_mut().create("/w/c");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    let full = harness.read("w");
    assert!(full.effects.is_empty(), "the change heard inside the read keeps its window open");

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

/// A look is not sent for a directory its burst could not read, so one that reads all it was sent
/// for leaves it as it is: the closing read after it meets the directory again and names it no more.
#[test]
fn a_look_leaves_what_its_burst_could_not_read_as_it_is() {
    let mut harness = Harness::new(["/w/a", "/w/d/"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    // `sealed` is made unheard: the closing read of the write alone meets it.
    harness.disk_mut().create("/w/sealed/");
    harness.disk_mut().write("/w/a", 1);
    harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("w");
    let first = harness.answer("w", undischarged(&harness, harness.request("w"), ["/w/sealed"]));
    assert_eq!(unreadable(&first), [path("/w/sealed")]);
    harness.advance(SETTLE / 2);
    harness.disk_mut().create("/w/d/e");
    harness.inject("/w/d", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("w");
    assert_eq!(chains(&harness, "w"), [Path::new("/w/d")], "fixture: a look, at what moved");

    harness.read("w");

    harness.advance_to_read("w");
    let again = harness.answer("w", undischarged(&harness, harness.request("w"), ["/w/sealed"]));
    assert_eq!(unreadable(&again), []);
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
