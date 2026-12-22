//! An anchor's loss and its return: a watch whose anchor leaves its name looks down its path for it
//! in the step that hears the loss, the read it sends once it finds it again takes the shape it
//! finds, and it runs where what returned differs from the baseline the loss kept. A read rooted
//! below the anchor that finds its root gone or denied loses nothing.

use super::{lifted, path, request, said, unreadable};
use specter_core::testkit::root_path;
use specter_core::{
    ClassSet, Departure, DescentWitness, Diagnostic, EffectCompletion, EffectOutcome, FsEvent,
    LossyPath, ProbeFailure, ProbeOutcome, ProbeRead, Sample, ScopeAccount, StateAccount,
    StateLabel, WatchOutcome,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Disk, Harness, MAX_SETTLE, NO_EVENTS, SETTLE, probe_response,
};
use specter_engine::{Baseline, Input, ReactionAccount, TreeSnapshot};
use std::path::{Path, PathBuf};
use std::slice;
use std::time::Duration;

/// An anchor whose own watch finds nothing at its name is not held: the ask is the name's absence,
/// seen, which the watch rests on standing on its directory, so no Seed is born on the look's word;
/// the directory's answer sends it down its path again, and what it then finds there appeared. Here
/// the first ask alone answers as if the anchor were gone, the disk holding it before and after:
/// the anchor is asked for twice, its directory between.
#[test]
fn an_anchor_whose_watch_finds_nothing_is_seen_to_go_before_any_seed() {
    let mut harness = Harness::new(["/w/"]);
    harness.watcher_mut().answer_next("/w", WatchOutcome::Vanished);

    harness.attach(request("w", "/w", DEFAULT_EVENTS));

    assert_eq!(harness.watcher().asks(), ["/w", "/", "/w"]);
    let StateAccount::Verifying { burst, .. } = harness.watch("w").state(harness.now()) else {
        panic!("its Seed reads: {:?}", harness.watch("w").state(harness.now()))
    };
    assert!(burst.opened.is_some(), "the departure is the absence: the anchor's arrival opens it");
}

/// A file anchor a directory took the place of is read as a directory once it is found again: the
/// watch's first read stats a file and finds none, and the Seed of the directory the look after it
/// finds walks it.
#[test]
fn recovery_from_file_to_dir_anchor_uses_subtree_probe() {
    let mut harness = Harness::new(["/var/log"]);
    harness.attach(request("watch", "/var/log", NO_EVENTS));
    assert!(matches!(harness.request("watch").read, ProbeRead::AnchorFile), "a file's stat");

    harness.disk_mut().remove("/var/log");
    harness.disk_mut().create("/var/log/");
    harness.read("watch");

    let request = harness.request("watch");
    assert!(matches!(request.read, ProbeRead::Subtree(_)), "a directory's walk: {request:?}");
}

/// A directory anchor a file took the place of is read as a file once it is found again: the watch's
/// first read walks a directory and finds none, and the Seed of the file the look after it finds
/// stats it.
#[test]
fn recovery_from_dir_to_file_anchor_uses_anchor_file_probe() {
    let mut harness = Harness::new(["/src/build/"]);
    harness.attach(request("watch", "/src/build", NO_EVENTS));
    assert!(matches!(harness.request("watch").read, ProbeRead::Subtree(_)), "a directory's walk");

    harness.disk_mut().remove("/src/build");
    harness.disk_mut().create("/src/build");
    harness.read("watch");

    let request = harness.request("watch");
    assert!(matches!(request.read, ProbeRead::AnchorFile), "a file's stat: {request:?}");
}

/// A read that cannot read its file anchor parks the watch; a directory made in the file's place,
/// heard at the parent, sends it down its path, and the Seed of the directory it finds walks it.
#[test]
fn anchor_loss_via_probe_failed_recovers_via_subtree() {
    let mut harness = Harness::new(["/var/log"]);
    harness.attach(request("watch", "/var/log", NO_EVENTS));
    harness.answer("watch", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }));
    let parked = StateAccount::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);

    harness.disk_mut().remove("/var/log");
    harness.disk_mut().create("/var/log/");
    harness.inject("/var", FsEvent::Changed(ClassSet::STRUCTURE));

    let request = harness.request("watch");
    assert!(matches!(request.read, ProbeRead::Subtree(_)), "a directory's walk: {request:?}");
}

/// A file watch whose anchor an atomic save replaces finds the replacement in the step that hears
/// the departure, never resting, so it says no line of its path, and runs once the window the
/// replacement opened closes: the replacement differs from the baseline its first read pinned, which
/// the loss keeps.
#[test]
fn replace_of_anchor_runs_where_its_return_differs_from_the_baseline() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("static", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("static");
    let found = harness.watch("static").baseline().clone();

    harness.disk_mut().replace("/watch/app.log");
    let saved = harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let returned = harness.watch("static");
    assert_eq!(returned.label(), StateLabel::Verifying, "found in the step of its loss");
    assert_eq!(said(&saved), [""; 0], "{:?}", saved.diagnostics);
    assert_eq!(returned.baseline(), &found, "the baseline stays across the loss");

    let fired = harness.conclude("static");
    assert_eq!(fired.effects().len(), 1, "the replacement runs: {:?}", fired.diagnostics);
    let (Some(TreeSnapshot::File(replacement)), Baseline::Snapshot(TreeSnapshot::File(original))) =
        (harness.watch("static").view(), &found)
    else {
        panic!("a file's view and baseline: {found:?}")
    };
    assert_ne!(replacement.fs_id(), original.fs_id(), "the run's view is another object");
}

/// An atomic save's note at the parent can come before the anchor's own: at rest it moves nothing,
/// and the anchor's departure after it finds the replacement at once, which runs with no note of
/// the parent's after it.
#[test]
fn parent_event_before_departure_still_recovers_and_fires() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("ordering-race", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("ordering-race");
    harness.disk_mut().replace("/watch/app.log");

    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    let resting = harness.watch("ordering-race");
    assert_eq!(
        resting.label(),
        StateLabel::Idle,
        "the parent's note moves a watch at rest nowhere"
    );
    assert!(!resting.is_probing());

    let found = harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    assert!(found.effects().is_empty(), "finding its anchor runs nothing");
    let fired = harness.conclude("ordering-race");
    assert_eq!(
        fired.effects().len(),
        1,
        "it runs with no note of the parent's after the departure"
    );
}

/// A closing read that finds the anchor gone loses it, as a removal racing the read does: the watch
/// waits for it in its directory, and the anchor made there again runs the change the read was sent
/// for, its tree differing from the baseline the loss kept.
#[test]
fn standard_vanished_recovers_live_anchor_and_fires() {
    let mut harness = Harness::new(["/watch/data/f.txt"]);
    harness.attach(request("data", "/watch/data", DEFAULT_EVENTS));
    harness.read("data");
    harness.disk_mut().write("/watch/data/f.txt", 1);
    harness.inject("/watch/data/f.txt", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("data");

    harness.disk_mut().remove("/watch/data");
    harness.read("data");
    let waiting =
        StateAccount::Pending { awaits: "data".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("data").state(harness.now()), waiting, "it waits, not parks");

    harness.disk_mut().create("/watch/data/");
    let found = harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert!(found.effects().is_empty(), "finding its anchor runs nothing");
    let fired = harness.conclude("data");
    assert_eq!(fired.effects().len(), 1, "the interrupted change runs once the anchor is back");
}

/// Saves that replace the anchor faster than its settle run once: each departure ends the Seed the
/// last return opened, and only the last Seed's window closes.
#[test]
fn replace_storm_within_settle_window_fires_once() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("storm", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("storm");

    for _ in 0..3 {
        harness.advance(Duration::from_millis(10));
        harness.disk_mut().replace("/watch/app.log");
        let saved = harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
        assert!(saved.effects().is_empty(), "nothing runs inside the storm");
        assert!(harness.watch("storm").is_probing(), "each return's Seed reads at its birth");
    }

    let fired = harness.conclude("storm");
    assert_eq!(fired.effects().len(), 1, "the storm runs once");
}

/// A name replaced each half `settle` until past `max_settle`, a file by a save and a directory made
/// again: the watch on the directory above runs at its deadline, forced, and the one on the name
/// itself runs nothing while that lasts, for each departure ends its burst, deadline and all, and
/// what it finds at the name opens another. It runs a `settle` after the last.
#[test]
fn an_anchor_replaced_past_its_deadline_runs_only_once_the_writer_stops() {
    let save: fn(&mut Disk) = |disk| disk.replace("/w/x");
    let remake: fn(&mut Disk) = |disk| {
        disk.remove("/w/x");
        disk.create("/w/x/");
        disk.create("/w/x/a");
    };
    for (stated, replace) in [("/w/x", save), ("/w/x/a", remake)] {
        // Each run of the watch on `anchor`, by when it ran after the first replacement and whether
        // it was forced, each read answered where it is sent.
        let runs = |anchor: &str| {
            let mut harness = Harness::new([stated]);
            let mut watch = request("w", anchor, DEFAULT_EVENTS);
            watch.parameters.settle.max_settle = SETTLE * 3;
            harness.attach(watch);
            harness.read("w");
            let (first, mut ran) = (harness.now(), Vec::new());
            for step in 0..12 {
                if step < 8 {
                    replace(harness.disk_mut());
                    harness.inject("/w/x", FsEvent::Gone(Departure::Removed));
                    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
                }
                harness.advance(Duration::ZERO);
                while harness.watch("w").is_probing() {
                    let out = harness.read("w");
                    let at = harness.now() - first;
                    ran.extend(out.effects().iter().map(|effect| (at, effect.forced)));
                }
                harness.advance(SETTLE / 2);
            }
            ran
        };

        assert_eq!(runs("/w"), [(SETTLE * 3, true)], "{stated}: at its deadline");
        let last = SETTLE / 2 * 7;
        assert_eq!(runs("/w/x"), [(last + SETTLE, false)], "{stated}: once the writer stops");
    }
}

/// A save while the last return's Seed reads cancels that read and finds the anchor again: the
/// cancelled read's late answer is stale and leaves the new Seed's read in flight, and the last save
/// runs once.
#[test]
fn repeated_departure_mid_verifying_cancels_and_recovers() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("mid-verify", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("mid-verify");
    harness.disk_mut().replace("/watch/app.log");
    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let cancelled = harness.request("mid-verify").clone();

    harness.disk_mut().replace("/watch/app.log");
    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let read = harness.request("mid-verify").correlation;
    assert_ne!(read, cancelled.correlation, "the new Seed's read is its own");

    let stale = harness.step(probe_response(&cancelled, harness.disk().probe(&cancelled)));
    let line = Diagnostic::StaleProbeResponse {
        owner: cancelled.owner,
        correlation: cancelled.correlation,
    };
    assert_eq!(stale.diagnostics[..], [line], "said once, by the one gate an answer passes");
    assert_eq!(harness.request("mid-verify").correlation, read, "the read in flight stands");

    let fired = harness.conclude("mid-verify");
    assert_eq!(fired.effects().len(), 1, "the last save runs once");
}

/// A file anchor replaced before its first read answers, then asked for again by a second watch under
/// a wider mask, as a kernel binds the slot anew and drops the departure queued on the old
/// registration: the watch placed anew is the first anchor's departure, so its read in flight, which
/// may have read the file that left, is sent again, and the file the name holds runs once, as one
/// that appeared.
#[test]
fn a_watch_placed_anew_under_an_unread_file_anchor_is_its_departure() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("first", "/w/f", ClassSet::CONTENT));
    let unread = harness.request("first").correlation;
    harness.disk_mut().replace("/w/f");

    harness.attach(request("second", "/w/f", ClassSet::CONTENT | ClassSet::METADATA));

    assert_ne!(harness.request("first").correlation, unread, "its read is sent again");
    let fired = harness.conclude("first");
    assert_eq!(fired.effects().len(), 1, "it runs once: {:?}", fired.diagnostics);
}

/// A departure told of a held anchor that never left its name, as a note raised by a registration
/// the slot has let go is, is taken for its loss: from rest it opens a burst, which reads the file
/// twice and runs nothing, counted suppressed.
#[test]
fn a_stale_departure_of_a_held_anchor_is_taken_for_its_loss() {
    let mut harness = Harness::new(["/w/f"]);
    harness.attach(request("w", "/w/f", DEFAULT_EVENTS));
    harness.read("w");

    harness.inject("/w/f", FsEvent::Gone(Departure::Removed));

    assert_eq!(harness.watch("w").label(), StateLabel::Verifying, "read again");
    harness.read("w");
    assert_eq!(harness.watch("w").label(), StateLabel::Batching, "and asked for quiet");
    let concluded = harness.conclude("w");
    assert!(concluded.effects().is_empty(), "the file its baseline holds: {concluded:?}");
    let ReactionAccount::Spawn { suppressed_count, .. } = harness.watch("w").reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(suppressed_count, 1);
}

/// A save that deletes the anchor and writes it anew: the look its departure sends finds no anchor
/// and the watch waits, said so; the write's note at the parent looks again, and that look, which
/// finds the anchor, says the wait lifted and nothing of waiting; the return runs.
#[test]
fn delete_then_write_awaits_narrated_then_recovers() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("del-then-write", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("del-then-write");
    let watch = harness.watch("del-then-write").id();

    harness.disk_mut().remove("/watch/app.log");
    let lost = harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    assert!(
        lost.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::PendingPathAwaitingSegment { watch: reference, prefix, segment }
                if reference.id == watch && *prefix == path("/watch") && segment == "app.log",
        )),
        "a loss's look that finds nothing says it waits: {:?}",
        lost.diagnostics,
    );
    let waiting = StateAccount::Pending {
        awaits: "app.log".into(),
        under: path("/watch"),
        unwatchable: None,
    };
    assert_eq!(harness.watch("del-then-write").state(harness.now()), waiting);

    harness.disk_mut().create("/watch/app.log");
    let found = harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(said(&found), ["pending_path_materialized"], "{:?}", found.diagnostics);
    assert_eq!(lifted(&found), Some((StateLabel::Pending, DescentWitness::Appeared)));
    assert!(harness.watch("del-then-write").is_probing(), "the return's Seed reads at its birth");
    let fired = harness.conclude("del-then-write");
    assert_eq!(fired.effects().len(), 1, "the save runs once its anchor is back");
}

/// `w` on `/w`, whose view lists `d/e/f`: a write at `f` heard, and the closing read it rests for
/// in flight, rooted at `f`'s listing.
fn walking_below_the_anchor() -> Harness {
    let mut harness = Harness::new(["/w/d/e/f"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().write("/w/d/e/f", 1);
    harness.inject("/w/d/e/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("w");
    assert_eq!(root_path(harness.request("w")), Path::new("/w/d/e"), "rooted at f's listing");
    harness
}

/// A read whose root below the anchor is gone, an `rm -rf` racing it, is no loss of the anchor: the
/// next read roots at the listing that held the root, and climbs no further than the removal reached,
/// at depth two, then at depth one, nothing let go and nothing said.
#[test]
fn a_walk_whose_root_below_the_anchor_is_gone_reads_the_listing_that_held_it() {
    let mut harness = walking_below_the_anchor();
    harness.disk_mut().remove("/w/d");
    let held: Vec<PathBuf> = harness.watcher().held().into_iter().map(Path::to_path_buf).collect();

    for listing in ["/w/d", "/w"] {
        let gone = harness.read("w");
        assert!(
            !gone.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeVanished { .. })),
            "a root below the anchor says nothing: {:?}",
            gone.diagnostics,
        );
        assert_eq!(harness.watcher().held(), held, "nothing let go");
        harness.advance_to_read("w");
        assert_eq!(root_path(harness.request("w")), Path::new(listing));
    }
}

/// A closing read in flight as its deadline falls, its root below the anchor gone, is no answer the
/// burst can end on: the next closing read goes in that step, with no rest before it, and its answer
/// is the burst's last.
#[test]
fn a_closing_read_whose_root_is_gone_at_a_reached_deadline_is_followed_at_once() {
    let mut harness = walking_below_the_anchor();
    harness.advance(MAX_SETTLE);
    harness.disk_mut().remove("/w/d/e");

    harness.read("w");

    assert_eq!(root_path(harness.request("w")), Path::new("/w/d"), "the listing that held it");
    let last = harness.read("w");
    let [effect] = last.effects() else { panic!("one Effect: {:?}", last.effects()) };
    assert!(effect.forced, "the deadline's");
}

/// A read whose root below the anchor may not be read could not read that directory: it is named
/// once, read again a window later, and at the deadline the burst's evidence is set aside, the
/// directory named again; the watch neither parks nor lets a watch go.
#[test]
fn a_walk_whose_root_below_the_anchor_may_not_be_read_retries_and_never_parks() {
    let mut harness = walking_below_the_anchor();
    let deadline = harness.now() + MAX_SETTLE;
    let held: Vec<PathBuf> = harness.watcher().held().into_iter().map(Path::to_path_buf).collect();
    let denied = || ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 });
    let root = LossyPath::from(Path::new("/w/d/e"));

    let first = harness.answer("w", denied());
    assert_eq!(
        unreadable(&first),
        slice::from_ref(&root),
        "named as a directory it could not read"
    );
    assert!(
        !first.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeFailed { .. })),
        "it says nothing of the anchor: {:?}",
        first.diagnostics,
    );
    harness.advance_to_read("w");
    assert_eq!(root_path(harness.request("w")), Path::new("/w/d/e"), "the same root, again");
    let mut last = harness.answer("w", denied());
    assert!(unreadable(&last).is_empty(), "named once a burst");
    while harness.watch("w").label() != StateLabel::Idle {
        harness.advance_to_read("w");
        assert!(harness.now() <= deadline, "its deadline ends the burst");
        last = harness.answer("w", denied());
    }

    let ceiling = Diagnostic::QuiescenceCeilingUnreadable {
        watch: harness.watch("w").reference(),
        first_unread: root,
    };
    assert!(last.diagnostics.contains(&ceiling), "{:?}", last.diagnostics);
    assert_eq!(harness.watcher().held(), held, "set aside, not parked: nothing let go");
}

/// `w` on `/w`, whose view lists `d/f`: its run over a write at `f`, the command having written `f`
/// again, and the read after the run in flight, rooted at `f`'s listing.
fn rebasing_below_the_anchor() -> Harness {
    let mut harness = Harness::new(["/w/d/f"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness.disk_mut().write("/w/d/f", 1);
    harness.inject("/w/d/f", FsEvent::Changed(ClassSet::CONTENT));
    let fired = harness.conclude("w");
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    harness.disk_mut().write("/w/d/f", 2);
    harness.inject("/w/d/f", FsEvent::Changed(ClassSet::CONTENT));
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    assert_eq!(root_path(harness.request("w")), Path::new("/w/d"), "rooted at f's listing");
    harness
}

/// A read after a run whose root below the anchor is gone, an `rm -rf` racing it, found a departure,
/// not the anchor's loss: nothing is said, and the burst it restarts is told the root left its name,
/// its first read a look at the listing that held it.
#[test]
fn a_rebase_whose_root_below_the_anchor_is_gone_restarts_on_its_departure() {
    let mut harness = rebasing_below_the_anchor();
    harness.disk_mut().remove("/w/d");

    let gone = harness.read("w");

    assert!(
        !gone.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeVanished { .. })),
        "a root below the anchor gone is no loss: {:?}",
        gone.diagnostics,
    );
    assert_eq!(harness.watch("w").label(), StateLabel::Batching, "a burst restarts on it");
    harness.advance_to_read("w");
    assert_eq!(root_path(harness.request("w")), Path::new("/w"), "the listing that held it");
}

/// A read after a run whose root below the anchor refuses its own `lstat` could not read: the root
/// is named, once, nothing is said of the anchor, which stands, and the watch rests, leaving what
/// its run absorbed to the next change's burst.
#[test]
fn a_rebase_denied_its_root_below_the_anchor_leaves_what_its_run_absorbed() {
    let mut harness = rebasing_below_the_anchor();

    let denied = harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));

    assert_eq!(unreadable(&denied), [path("/w/d")], "named once");
    assert!(
        !denied.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProbeFailed { .. })),
        "it says nothing of the anchor: {:?}",
        denied.diagnostics,
    );
    let left = ScopeAccount::Paths(Sample { count: 1, first: vec![path("/w/d/f")] });
    assert_eq!(
        harness.watch("w").state(harness.now()),
        StateAccount::Idle { left_unread: Some(left) }
    );
}
