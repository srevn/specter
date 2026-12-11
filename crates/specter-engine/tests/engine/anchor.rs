//! An anchor's loss and its return: a watch whose anchor leaves its name looks for it under its
//! parent at once, the read it sends once it finds it again takes the shape it finds, and it runs
//! where what returned differs from the baseline the loss kept. A read rooted below the anchor that
//! finds its root gone or denied loses nothing.

use super::{path, unreadable};
use specter_core::testkit::target_path;
use specter_core::{
    Baseline, ClassSet, Departure, Diagnostic, EffectCompletion, EffectOutcome, FsEvent, LossyPath,
    ProbeFailure, ProbeOutcome, ProbeRequest, Sample, ScopeAccount, StateLabel, SubAttachAnchor,
    SubAttachRequest, TreeSnapshot, WatchState,
};
use specter_engine::Input;
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS, anchor_request, probe_response,
};
use std::path::{Path, PathBuf};
use std::slice;
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`, hearing `events`.
fn request(name: &str, anchor: &str, events: ClassSet) -> SubAttachRequest {
    let anchor = SubAttachAnchor::Path(PathBuf::from(anchor));
    SubAttachRequest { events, ..anchor_request(name, anchor) }
}

/// An anchor whose own watch finds nothing at its name is lost, whether its Seed has read or not:
/// its claim would otherwise rest on no watch. Here the look that found it is answered as the disk
/// stood before its removal, so the watch its arrival asks for finds nothing. The loss is witnessed,
/// as an observed one is: the watch looks for its anchor under its parent, and runs on its return.
#[test]
fn an_anchor_whose_watch_finds_nothing_is_lost_before_its_seed_reads() {
    let mut harness = Harness::new(["/w/"]);
    harness.step(Input::AttachSub(request("w", "/w", DEFAULT_EVENTS)));
    let found = harness.disk().probe(harness.request("w"));
    harness.disk_mut().remove("/w");

    harness.answer("w", found);

    let looking = WatchState::Pending { awaits: "w".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("w").state(harness.now()), looking);
    harness.read("w");
    harness.disk_mut().create("/w/");
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("w");
    let fired = harness.conclude("w");
    assert_eq!(fired.effects().len(), 1, "its return runs: {:?}", fired.diagnostics);
}

/// A file anchor a directory took the place of is read as a directory once it is found again: the
/// watch's first read stats a file, and the read its recovery sends walks the directory.
#[test]
fn recovery_from_file_to_dir_anchor_uses_subtree_probe() {
    let mut harness = Harness::new(["/var/log"]);
    harness.attach(request("watch", "/var/log", NO_EVENTS));
    assert!(matches!(harness.request("watch"), ProbeRequest::AnchorFile { .. }), "a file's stat");

    harness.disk_mut().remove("/var/log");
    harness.disk_mut().create("/var/log/");
    harness.read("watch");
    let looking =
        WatchState::Pending { awaits: "log".into(), under: path("/var"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), looking);

    harness.read("watch");
    let read = harness.request("watch");
    assert!(matches!(read, ProbeRequest::Subtree { .. }), "a directory's walk: {read:?}");
}

/// A directory anchor a file took the place of is read as a file once it is found again: the watch's
/// first read walks a directory, and the read its recovery sends stats the file.
#[test]
fn recovery_from_dir_to_file_anchor_uses_anchor_file_probe() {
    let mut harness = Harness::new(["/src/build/"]);
    harness.attach(request("watch", "/src/build", NO_EVENTS));
    assert!(matches!(harness.request("watch"), ProbeRequest::Subtree { .. }), "a directory's walk");

    harness.disk_mut().remove("/src/build");
    harness.disk_mut().create("/src/build");
    harness.read("watch");
    let looking =
        WatchState::Pending { awaits: "build".into(), under: path("/src"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), looking);

    harness.read("watch");
    let read = harness.request("watch");
    assert!(matches!(read, ProbeRequest::AnchorFile { .. }), "a file's stat: {read:?}");
}

/// A read that cannot read its file anchor parks the watch; a directory made in the file's place,
/// heard at the parent, sends it looking for its anchor, and the read its recovery sends walks the
/// directory it finds.
#[test]
fn anchor_loss_via_probe_failed_recovers_via_subtree() {
    let mut harness = Harness::new(["/var/log"]);
    harness.attach(request("watch", "/var/log", NO_EVENTS));
    harness.answer("watch", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 5 }));
    let parked = WatchState::Parked { resumes_at: Some(path("/var")) };
    assert_eq!(harness.watch("watch").state(harness.now()), parked);

    harness.disk_mut().remove("/var/log");
    harness.disk_mut().create("/var/log/");
    harness.inject("/var", FsEvent::Changed(ClassSet::STRUCTURE));
    let looking =
        WatchState::Pending { awaits: "log".into(), under: path("/var"), unwatchable: None };
    assert_eq!(harness.watch("watch").state(harness.now()), looking);

    harness.read("watch");
    let read = harness.request("watch");
    assert!(matches!(read, ProbeRequest::Subtree { .. }), "a directory's walk: {read:?}");
}

/// A file watch whose anchor an atomic save replaces looks for it under its parent at once, which
/// the save's note there finds it doing, and runs once the window the replacement opened closes:
/// the replacement differs from the baseline its first read pinned, which the loss keeps.
#[test]
fn replace_of_anchor_runs_where_its_return_differs_from_the_baseline() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("static", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("static");
    let found = harness.watch("static").baseline().clone();

    harness.disk_mut().replace("/watch/app.log");
    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let lost = harness.watch("static");
    let looking =
        WatchState::Pending { awaits: "app.log".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(lost.state(harness.now()), looking);
    assert_eq!(lost.baseline(), &found, "the baseline stays across the loss");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("static");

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
/// and the anchor's departure after it sends the watch looking for the replacement at once, which
/// runs with no note of the parent's after it.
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

    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let found = harness.read("ordering-race");
    assert!(found.effects().is_empty(), "finding its anchor runs nothing");
    let fired = harness.conclude("ordering-race");
    assert_eq!(
        fired.effects().len(),
        1,
        "it runs with no note of the parent's after the departure"
    );
}

/// A closing read that finds the anchor gone loses it, as a removal racing the read does: the watch
/// looks for it under its parent, and the anchor made there again runs the change the read was sent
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
    let looking =
        WatchState::Pending { awaits: "data".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("data").state(harness.now()), looking, "it looks, not parks");

    harness.disk_mut().create("/watch/data/");
    let found = harness.read("data");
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
        harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
        assert_eq!(harness.watch("storm").label(), StateLabel::Pending, "each save loses it");
        let found = harness.read("storm");
        assert!(found.effects().is_empty(), "nothing runs inside the storm");
        assert!(harness.watch("storm").is_probing(), "each return's Seed reads at its birth");
    }

    let fired = harness.conclude("storm");
    assert_eq!(fired.effects().len(), 1, "the storm runs once");
}

/// A save while the last return's Seed reads cancels that read and sends the watch looking again:
/// the cancelled read's late answer is stale and leaves the look in flight, and the last save runs
/// once.
#[test]
fn repeated_departure_mid_verifying_cancels_and_recovers() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("mid-verify", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("mid-verify");
    harness.disk_mut().replace("/watch/app.log");
    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    harness.read("mid-verify");
    let cancelled = harness.request("mid-verify").clone();

    harness.disk_mut().replace("/watch/app.log");
    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    assert_eq!(harness.watch("mid-verify").label(), StateLabel::Pending);
    let look = harness.request("mid-verify").correlation();
    assert_ne!(look, cancelled.correlation(), "the look is a read of its own");

    let stale = harness.step(probe_response(&cancelled, harness.disk().probe(&cancelled)));
    let line = Diagnostic::StaleProbeResponse {
        owner: cancelled.owner(),
        correlation: cancelled.correlation(),
    };
    assert_eq!(stale.diagnostics[..], [line], "said once, by the one gate an answer passes");
    assert_eq!(harness.request("mid-verify").correlation(), look, "the look stands");

    harness.read("mid-verify");
    let fired = harness.conclude("mid-verify");
    assert_eq!(fired.effects().len(), 1, "the last save runs once");
}

/// A save that deletes the anchor and writes it anew: the look its departure sends finds no anchor
/// and waits, said so where a loss stands behind the look; the write's note at the parent looks
/// again, and that look, which finds the anchor, says nothing of waiting; the return runs.
#[test]
fn delete_then_write_awaits_narrated_then_recovers() {
    let mut harness = Harness::new(["/watch/app.log"]);
    harness.attach(request("del-then-write", "/watch/app.log", DEFAULT_EVENTS));
    harness.read("del-then-write");
    let profile = harness.watch("del-then-write").profile();

    harness.disk_mut().remove("/watch/app.log");
    harness.inject("/watch/app.log", FsEvent::Gone(Departure::Removed));
    let waiting = harness.read("del-then-write");
    assert!(
        waiting.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::PendingPathAwaitingSegment { profile: p, segment, .. }
                if *p == profile && segment == "app.log",
        )),
        "a loss's look that finds nothing says it waits: {:?}",
        waiting.diagnostics,
    );
    let looking =
        WatchState::Pending { awaits: "app.log".into(), under: path("/watch"), unwatchable: None };
    assert_eq!(harness.watch("del-then-write").state(harness.now()), looking);
    assert!(!harness.watch("del-then-write").is_probing(), "it waits for the next note");

    harness.disk_mut().create("/watch/app.log");
    harness.inject("/watch", FsEvent::Changed(ClassSet::STRUCTURE));
    let found = harness.read("del-then-write");
    assert!(
        !found
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::PendingPathAwaitingSegment { .. })),
        "a look that finds the anchor says nothing of waiting: {:?}",
        found.diagnostics,
    );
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
    assert_eq!(target_path(harness.request("w")), Path::new("/w/d/e"), "rooted at f's listing");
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
        assert_eq!(target_path(harness.request("w")), Path::new(listing));
    }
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
    assert_eq!(target_path(harness.request("w")), Path::new("/w/d/e"), "the same root, again");
    let mut last = harness.answer("w", denied());
    assert!(unreadable(&last).is_empty(), "named once a burst");
    while harness.watch("w").label() != StateLabel::Idle {
        harness.advance_to_read("w");
        assert!(harness.now() <= deadline, "its deadline ends the burst");
        last = harness.answer("w", denied());
    }

    let ceiling = Diagnostic::QuiescenceCeilingUnreadable {
        profile: harness.watch("w").profile(),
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
    assert_eq!(target_path(harness.request("w")), Path::new("/w/d"), "rooted at f's listing");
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
    assert_eq!(target_path(harness.request("w")), Path::new("/w"), "the listing that held it");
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
        WatchState::Idle { left_unread: Some(left) }
    );
}
